//! Read the same device as QingpingWidget. No account data lives in Smooth's configuration.
use crate::{util, web};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::*;

#[derive(Debug, PartialEq)]
pub enum Failure {
    Setup,
    Authorization,
    Connection,
    NoReading,
}

pub const WINDOW: i64 = 5 * 3600;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Metric {
    #[default]
    Co2,
    Temperature,
    Humidity,
}
impl Metric {
    pub const ALL: [Self; 3] = [Self::Co2, Self::Temperature, Self::Humidity];
}

pub struct History {
    pub end: i64,
    pub samples: BTreeMap<i64, [Option<f64>; 3]>,
}

impl History {
    pub fn series(&self, metric: Metric) -> Vec<(i64, f64)> {
        self.samples.iter().filter_map(|(&t, values)| Some((t, values[metric as usize]?))).collect()
    }

    /// The live endpoint can be one upload ahead of the history endpoint.
    pub fn include_latest(&mut self, reading: &Reading) {
        for (i, value) in [reading.co2, reading.temperature, reading.humidity].into_iter().enumerate() {
            if let (Some(t), Some(v)) = (reading.times[i], value) {
                if (self.end - WINDOW..=self.end).contains(&t) {
                    self.samples.entry(t).or_default()[i] = Some(v);
                }
            }
        }
    }

    fn add_page(&mut self, body: &[u8]) -> Result<(usize, Option<usize>)> {
        let root: Value = serde_json::from_slice(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body)).map_err(|_| Failure::Connection)?;
        let rows = root["data"].as_array().or_else(|| root.as_array()).ok_or(Failure::Connection)?;
        for row in rows {
            let Some(t) = timestamp(&row["timestamp"]) else { continue };
            if !(self.end - WINDOW..=self.end).contains(&t) {
                continue;
            }
            let values = measurements(row);
            if values.iter().any(Option::is_some) {
                let entry = self.samples.entry(t).or_default();
                for (slot, value) in entry.iter_mut().zip(values) {
                    if value.is_some() {
                        *slot = value;
                    }
                }
            }
        }
        Ok((rows.len(), integer(&root["total"]).and_then(|n| usize::try_from(n).ok())))
    }
}

#[derive(Default)]
pub struct Reading {
    pub mac: String,
    pub name: String,
    pub co2: Option<f64>,
    pub temperature: Option<f64>,
    pub humidity: Option<f64>,
    pub sampled: Option<i64>,
    pub times: [Option<i64>; 3],
}

impl Reading {
    pub fn stale(&self, now: i64) -> bool {
        self.sampled.is_some_and(|at| now - at > 30 * 60)
    }
}

#[derive(Default)]
pub struct Client {
    account: Vec<u8>, // DPAPI ciphertext, compared again before reusing a token
    token: String,
    expires: i64,
    minutes: u64,
    selected: String,
}

type Result<T> = std::result::Result<T, Failure>;

impl Client {
    pub fn interval(&self) -> u64 {
        self.minutes.clamp(1, 60)
    }

    pub fn refresh(&mut self) -> Result<Reading> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or(Failure::Setup)?;
        let bytes = std::fs::read(std::path::PathBuf::from(base).join(r"QingpingWidget\account.dat")).map_err(|_| Failure::Setup)?;
        if bytes != self.account {
            *self = Self { account: bytes, ..Self::default() };
        }
        let body = self.get("https://apis.cleargrass.com/v1/apis/devices?")?;
        parse(&body, &self.selected)
    }

    pub fn history(&mut self, mac: &str) -> Result<History> {
        if mac.is_empty() {
            return Err(Failure::NoReading);
        }
        let mac = smooth_core::search::encode(mac);
        let end = util::now();
        let start = end - WINDOW;
        let mut history = History { end, samples: BTreeMap::new() };
        let mut offset = 0;
        // Bound pagination even when the server ignores offset or reports an invalid total.
        let mut previous = Vec::new();
        for _ in 0..100 {
            let url = format!("https://apis.cleargrass.com/v1/apis/devices/data?mac={mac}&start_time={start}&end_time={end}&limit=200&offset={offset}&");
            let body = self.get(&url)?;
            if body == previous {
                return Err(Failure::Connection);
            }
            let (count, total) = history.add_page(&body)?;
            previous = body;
            offset += count;
            if count == 0 || total.map_or(count < 200, |n| offset >= n) {
                return Ok(history);
            }
        }
        Err(Failure::Connection)
    }

    fn get(&mut self, prefix: &str) -> Result<Vec<u8>> {
        for attempt in 0..2 {
            if self.token.is_empty() || util::now() >= self.expires {
                self.login()?;
            }
            let ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
            let url = format!("{prefix}timestamp={ms}");
            match web::authenticated(&url, &format!("Bearer {}", self.token), None) {
                Ok(body) => return Ok(body),
                Err(e) if web::unauthorized(&e) => {
                    self.token.clear();
                    if attempt == 1 {
                        return Err(Failure::Authorization);
                    }
                }
                Err(_) => return Err(Failure::Connection),
            }
        }
        Err(Failure::Authorization)
    }

    fn login(&mut self) -> Result<()> {
        let cfg = account(&self.account)?;
        self.minutes = cfg.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
        self.selected = cfg.get(4).cloned().unwrap_or_default();
        let basic = basic_auth(format!("{}:{}", cfg[0], cfg[1]).as_bytes()).map_err(|_| Failure::Setup)?;
        let response = web::authenticated("https://oauth.cleargrass.com/oauth2/token", &format!("Basic {basic}"), Some(b"grant_type=client_credentials&scope=device_full_access")).map_err(|e| {
            if web::unauthorized(&e) {
                Failure::Authorization
            } else {
                Failure::Connection
            }
        })?;
        let body: Value = serde_json::from_slice(&response).map_err(|_| Failure::Connection)?;
        let token = body["access_token"].as_str().filter(|s| !s.is_empty()).ok_or(Failure::Authorization)?;
        self.token = token.to_owned();
        self.expires = util::now() + (integer(&body["expires_in"]).unwrap_or(3600).clamp(61, 86400) - 60);
        Ok(())
    }
}

fn account(bytes: &[u8]) -> Result<Vec<String>> {
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err(Failure::Setup);
    }
    let input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as _ };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output).map_err(|_| Failure::Setup)?;
        if output.pbData.is_null() {
            return Err(Failure::Setup);
        }
        // DPAPI owns this allocation until LocalFree. Parse into owned strings before releasing it.
        let plain = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let cfg = serde_json::from_slice::<Vec<String>>(plain);
        plain.fill(0);
        let _ = LocalFree(Some(HLOCAL(output.pbData as _)));
        cfg.ok().filter(|v| v.len() >= 2 && !v[0].is_empty() && !v[1].is_empty()).ok_or(Failure::Setup)
    }
}

fn basic_auth(bytes: &[u8]) -> windows::core::Result<String> {
    let flags = CRYPT_STRING(CRYPT_STRING_BASE64.0 | CRYPT_STRING_NOCRLF);
    let mut length = 0;
    unsafe {
        CryptBinaryToStringA(bytes, flags, None, &mut length).ok()?;
        let mut buffer = vec![0; length as usize];
        CryptBinaryToStringA(bytes, flags, Some(windows::core::PSTR(buffer.as_mut_ptr())), &mut length).ok()?;
        buffer.truncate(length as usize);
        Ok(String::from_utf8_lossy(&buffer).trim_end_matches('\0').into())
    }
}

fn integer(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}

fn field(v: &Value) -> &Value {
    if v.is_object() {
        if !v["status"].is_null() && integer(&v["status"]) != Some(0) {
            return &Value::Null;
        }
        &v["value"]
    } else {
        v
    }
}

fn timestamp(v: &Value) -> Option<i64> {
    integer(field(v)).map(|t| if t >= 100_000_000_000 { t / 1000 } else { t }).filter(|t| (1..4_102_444_800).contains(t))
}

fn measurements(data: &Value) -> [Option<f64>; 3] {
    let number = |k: &str| {
        let v = field(&data[k]);
        v.as_f64().or_else(|| v.as_str()?.parse().ok()).filter(|n| n.is_finite())
    };
    [number("co2").filter(|n| *n > 0.0 && *n <= 1_000_000.0), number("temperature").filter(|n| (-100.0..=150.0).contains(n)), number("humidity").filter(|n| (0.0..=100.0).contains(n))]
}

fn parse(body: &[u8], selected: &str) -> Result<Reading> {
    let root: Value = serde_json::from_slice(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body)).map_err(|_| Failure::Connection)?;
    let devices = root.as_array().or_else(|| root["devices"].as_array()).or_else(|| root["data"]["devices"].as_array()).ok_or(Failure::Connection)?;
    devices
        .iter()
        .filter_map(|item| {
            let info = &item["info"];
            if !selected.is_empty() && !info["mac"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(selected)) {
                return None;
            }
            let data = &item["data"];
            let [co2, temperature, humidity] = measurements(data);
            if co2.is_none() && temperature.is_none() && humidity.is_none() {
                return None;
            }
            let common = timestamp(&data["timestamp"]);
            let times = ["co2", "temperature", "humidity"].map(|key| timestamp(&data[key]["timestamp"]).or(common));
            let sampled = [co2, temperature, humidity].into_iter().zip(times).find_map(|(value, time)| value.and(time));
            let mac = info["mac"].as_str().unwrap_or_default().to_owned();
            let name = info["name"].as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).take(64).collect();
            Some(Reading { mac, name, co2, temperature, humidity, sampled, times })
        })
        .min_by_key(|r| r.co2.is_none())
        .ok_or(Failure::NoReading)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_co2_unless_a_device_was_selected() {
        let body = br#"{"data":{"devices":[{"info":{"mac":"AA"},"data":{"temperature":{"value":0},"humidity":{"value":"54.5"}}},{"info":{"mac":"BB"},"data":{"co2":{"value":"675","timestamp":1700000000123}}}]}}"#;
        let auto = parse(body, "").unwrap();
        assert_eq!((auto.co2, auto.sampled), (Some(675.0), Some(1700000000)));
        assert!(auto.stale(1700001801));
        let named = parse(body, "aa").unwrap();
        assert_eq!((named.temperature, named.humidity, named.co2), (Some(0.0), Some(54.5), None));
        assert!(matches!(parse(body, "CC"), Err(Failure::NoReading)));
    }

    #[test]
    fn handles_optional_metrics_and_bad_responses() {
        let sample = parse(br#"[{"data":{"co2":{"value":700},"timestamp":{"value":"1700000000"},"humidity":{"value":101}}}]"#, "").unwrap();
        assert_eq!((sample.sampled, sample.humidity), (Some(1700000000), None));
        assert!(matches!(parse(br#"{"devices":[{"data":{"co2":{"value":"NaN"}}}]}"#, ""), Err(Failure::NoReading)));
        assert!(matches!(parse(b"<html>", ""), Err(Failure::Connection)));
        assert_eq!(basic_auth(b"key:secret").unwrap(), "a2V5OnNlY3JldA==");
    }

    #[test]
    fn five_hour_window_orders_and_merges_pages_without_inventing_values() {
        let mut h = History { end: 1700018000, samples: BTreeMap::new() };
        let first = br#"{"data":[{"timestamp":{"value":1700018000000},"temperature":"21.5","co2":705},{"timestamp":1700000000,"humidity":53},{"timestamp":1699999999,"co2":500}],"total":"5"}"#;
        assert_eq!(h.add_page(first).unwrap(), (3, Some(5)));
        h.add_page(br#"[{"timestamp":"1700000000","temperature":0,"co2":{"value":1,"status":2}},{"timestamp":1700018001,"temperature":10}]"#).unwrap();
        assert_eq!(h.series(Metric::Co2), [(1700018000, 705.0)]);
        assert_eq!(h.series(Metric::Temperature), [(1700000000, 0.0), (1700018000, 21.5)]);
        assert_eq!(h.series(Metric::Humidity), [(1700000000, 53.0)]);
        assert!(h.add_page(b"{}").is_err());
    }

    #[test]
    fn live_points_keep_their_own_timestamps_and_merge_at_equal_times() {
        let mut h = History { end: 1700018000, samples: BTreeMap::new() };
        h.add_page(br#"[{"timestamp":1700017000,"humidity":35,"temperature":18.5}]"#).unwrap();
        let r = parse(br#"[{"data":{"temperature":{"value":19,"timestamp":1700017000},"humidity":{"value":39,"timestamp":1699900000},"co2":{"value":788,"timestamp":1700017900}}}]"#, "").unwrap();
        h.include_latest(&r);
        assert_eq!(h.series(Metric::Co2), [(1700017900, 788.0)]);
        assert_eq!(h.series(Metric::Temperature), [(1700017000, 19.0)]);
        assert_eq!(h.series(Metric::Humidity), [(1700017000, 35.0)]);
    }

    #[test]
    #[ignore = "Uses the current Windows user's QingpingWidget account and the live service"]
    fn live_qingping() {
        let mut client = Client::default();
        let r = client.refresh().unwrap();
        let mut history = client.history(&r.mac).unwrap();
        assert!(!history.samples.is_empty());
        history.include_latest(&r);
        for metric in Metric::ALL {
            let series = history.series(metric);
            println!("{} samples, oldest {} min, newest {} min", series.len(), series.first().map_or(-1, |s| (history.end - s.0) / 60), series.last().map_or(-1, |s| (history.end - s.0) / 60));
        }
        println!("CO2 {:?}, temperature {:?}, humidity {:?}, stale {}, interval {} min", r.co2, r.temperature, r.humidity, r.stale(util::now()), client.interval());
    }
}
