//! The day and date-time values of the flags that bound a window (`--from`, `--to`) or date a
//! token (`--expires-at`, `--not-before`). Each is read here into the text sent and a number
//! the range checks compare, so a day that does not exist (`2026-02-30`), a time with no zone,
//! which the server would read by a guess, or text such as `tomorrow` is refused before
//! anything is sent, and a range that ends before it starts is refused by
//! [`refuse_reversed`] rather than answered with an empty list.

use hippius::{Error, Result};

/// A day of a `DAY` flag: the text sent, and its days since 1970, which the range checks
/// compare.
#[derive(Debug, Clone)]
pub(crate) struct Day {
    pub(crate) text: String,
    pub(crate) unix_day: u64,
}

/// The refusal of a [`day`].
const DAY_SHAPE: &str =
    "a day is YYYY-MM-DD, a date from 1970 on that exists, such as `2026-09-30`";

/// A day that exists, as `YYYY-MM-DD`: the servers take only that form, and a day such as
/// `2026-02-30` is refused here rather than by the server.
pub(crate) fn day(text: &str) -> std::result::Result<Day, String> {
    match hippius::unix_day(text) {
        Some(unix_day) => Ok(Day {
            text: text.to_owned(),
            unix_day,
        }),
        None => Err(DAY_SHAPE.to_owned()),
    }
}

/// A time of a `DATETIME` flag: the text sent, and the instant it names in seconds since
/// 1970, which the range checks compare.
#[derive(Debug, Clone)]
pub(crate) struct DateTime {
    pub(crate) text: String,
    pub(crate) seconds: u64,
}

/// The refusal of a [`date_time`].
const DATE_TIME_SHAPE: &str =
    "a time is RFC 3339 with `Z` or an offset, such as `2026-10-27T09:30:00Z`";

/// An RFC 3339 time with `Z` or an offset, a date that exists, and no leap second, as
/// [`hippius::rfc3339_seconds`] reads it. A time with no zone is refused: the server would
/// read it in a zone of its own choosing. A leap second (`:60`) is refused too, as the API's
/// parser refuses one in a request. A lowercase `t` or `z` is sent uppercase, as the API
/// writes them.
pub(crate) fn date_time(value: &str) -> std::result::Result<DateTime, String> {
    let text = value.replace('t', "T").replace('z', "Z");
    // A time that parsed is `YYYY-MM-DDTHH:MM:SS...`, so the seconds are 6..8 after the `T`.
    let leap = text
        .split_once('T')
        .is_some_and(|(_, clock)| clock.get(6..8) == Some("60"));
    hippius::rfc3339_seconds(&text)
        .filter(|_| !leap)
        .map(|seconds| DateTime { text, seconds })
        .ok_or_else(|| DATE_TIME_SHAPE.to_owned())
}

/// The shortest value a refusal does not repeat (tenet 9): a value that long may be a secret
/// passed in the wrong place, so a day is named and an RFC 3339 time, at least 20 characters,
/// is not.
const UNREPEATED_CHARS: usize = 20;

/// Refuses a window whose start, given to the flag `from`, is after its end, given to `to`;
/// both ends must be given for there to be anything to compare. An equal start and end pass:
/// whether an empty window is useful is the server's to judge. The message names each value
/// shorter than [`UNREPEATED_CHARS`] beside its flag, and only the flag otherwise.
pub(crate) fn refuse_reversed<T>(
    (from, start): (&str, Option<&T>),
    (to, end): (&str, Option<&T>),
    key: impl Fn(&T) -> (u64, &str),
) -> Result<()> {
    let (Some(start), Some(end)) = (start, end) else {
        return Ok(());
    };
    let ((start, start_text), (end, end_text)) = (key(start), key(end));
    if start > end {
        let named = |flag: &str, text: &str| {
            if text.chars().count() < UNREPEATED_CHARS {
                format!("`{flag}` `{text}`")
            } else {
                format!("`{flag}`")
            }
        };
        return Err(Error::usage(
            format!(
                "{} is after {}",
                named(from, start_text),
                named(to, end_text)
            ),
            format!("pass a `{from}` on or before `{to}`"),
        ));
    }
    Ok(())
}

impl Day {
    /// [`refuse_reversed`] of the days given to `--from` and `--to`.
    pub(crate) fn refuse_reversed(from: Option<&Self>, to: Option<&Self>) -> Result<()> {
        refuse_reversed(("--from", from), ("--to", to), |day| {
            (day.unix_day, day.text.as_str())
        })
    }

    /// Refuses a window whose start is after its end, or that spans more than `max_days`
    /// UTC days, both ends counted, when both ends are given.
    pub(crate) fn refuse_range(
        from: Option<&Self>,
        to: Option<&Self>,
        max_days: u64,
    ) -> Result<()> {
        Self::refuse_reversed(from, to)?;
        if let (Some(from), Some(to)) = (from, to) {
            let days = to.unix_day - from.unix_day + 1;
            if days > max_days {
                return Err(Error::usage(
                    format!(
                        "the range from `{}` to `{}` is {days} days, more than {max_days}",
                        from.text, to.text
                    ),
                    format!("pass a range of at most {max_days} days, both ends counted"),
                ));
            }
        }
        Ok(())
    }
}

impl DateTime {
    /// [`refuse_reversed`] of the times given to the flags `from` and `to`.
    pub(crate) fn refuse_reversed(
        (from, start): (&str, Option<&Self>),
        (to, end): (&str, Option<&Self>),
    ) -> Result<()> {
        refuse_reversed((from, start), (to, end), |time| {
            (time.seconds, time.text.as_str())
        })
    }

    /// The text sent, for an optional flag.
    pub(crate) fn text_of(time: Option<&Self>) -> Option<&str> {
        time.map(|time| time.text.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_exists() {
        assert_eq!(day("2024-02-29").unwrap().text, "2024-02-29");
        for bad in [
            "2026-02-29",
            "2026-02-30",
            "2026-13-01",
            "2026-09-31",
            "1969-12-31",
            "2026-9-1",
            "",
        ] {
            assert_eq!(day(bad).unwrap_err(), DAY_SHAPE, "{bad}");
        }
    }

    #[test]
    fn a_date_time_is_rfc_3339_with_a_zone_on_a_date_that_exists() {
        for good in [
            "2026-10-27T09:30:00Z",
            "2026-10-27T09:30:00.5Z",
            "2026-10-27T09:30:00.123456+02:00",
            "2026-10-27T09:30:00-05:30",
        ] {
            assert_eq!(date_time(good).unwrap().text, good);
        }
        let lower = date_time("2026-10-27t09:30:00z").unwrap();
        assert_eq!(lower.text, "2026-10-27T09:30:00Z");
        assert_eq!(lower.seconds, 1_793_093_400);
        // An offset moves the instant, not the text.
        assert_eq!(
            date_time("2026-10-27T11:30:00+02:00").unwrap().seconds,
            lower.seconds
        );
        for bad in [
            "",
            "tomorrow",
            "2026-10-27",
            "2026-10-27T09:30:00",
            "2026-02-30T00:00:00Z",
            "2026-10-27T24:00:00Z",
            "2026-10-27T09:30:60Z",
            "2026-10-27 09:30:00Z",
            "2026-10-27T09:30:00+24:00",
        ] {
            assert_eq!(date_time(bad).unwrap_err(), DATE_TIME_SHAPE, "{bad}");
        }
    }

    #[test]
    fn a_reversed_window_is_refused_and_an_open_or_empty_one_passes() {
        let at = |text| date_time(text).unwrap();
        let (early, late) = (at("2026-12-01T00:00:00Z"), at("2026-12-10T00:00:00Z"));
        let error =
            DateTime::refuse_reversed(("--from", Some(&late)), ("--to", Some(&early))).unwrap_err();
        assert_eq!(error.code(), hippius::Code::Usage);
        assert_eq!(error.message(), "`--from` is after `--to`");
        assert_eq!(error.hint(), Some("pass a `--from` on or before `--to`"));
        for (from, to) in [
            (Some(&early), Some(&late)),
            (Some(&early), Some(&early)),
            (Some(&late), None),
            (None, Some(&early)),
        ] {
            assert!(DateTime::refuse_reversed(("--from", from), ("--to", to)).is_ok());
        }
        // The offset counts: 01:00+02:00 is 23:00Z the day before.
        let (offset, utc) = (at("2026-12-02T01:00:00+02:00"), at("2026-12-01T23:30:00Z"));
        assert!(DateTime::refuse_reversed(("--from", Some(&offset)), ("--to", Some(&utc))).is_ok());
        let (a, b) = (day("2026-12-10").unwrap(), day("2026-12-01").unwrap());
        let error = Day::refuse_reversed(Some(&a), Some(&b)).unwrap_err();
        assert_eq!(
            error.message(),
            "`--from` `2026-12-10` is after `--to` `2026-12-01`"
        );
        assert!(Day::refuse_reversed(Some(&b), Some(&a)).is_ok());

        let (start, leap_end, over) = (
            day("2024-01-01").unwrap(),
            day("2024-12-31").unwrap(),
            day("2025-01-01").unwrap(),
        );
        assert!(Day::refuse_range(Some(&start), Some(&leap_end), 366).is_ok());
        assert!(Day::refuse_range(Some(&start), None, 366).is_ok());
        let too_long = Day::refuse_range(Some(&start), Some(&over), 366).unwrap_err();
        assert_eq!(
            too_long.message(),
            "the range from `2024-01-01` to `2025-01-01` is 367 days, more than 366"
        );
        assert_eq!(
            too_long.hint(),
            Some("pass a range of at most 366 days, both ends counted")
        );
    }
}
