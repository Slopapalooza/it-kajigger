//! The tile's fields: what LogonUI lays out, and what each shows for a given `View`.

use crate::tile::{text, View};

pub const FID_LOGO: u32 = 0;
pub const FID_LABEL: u32 = 1;
pub const FID_TITLE: u32 = 2;
pub const FID_STATUS: u32 = 3;
pub const FID_MATCH: u32 = 4;
pub const FID_PLACE: u32 = 5;
pub const FID_COUNTDOWN: u32 = 6;
pub const FID_LINK: u32 = 7;
pub const FID_NEW_CODE: u32 = 8;
pub const FIELD_COUNT: u32 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The large tile picture: the provider's logo, then the QR code once a code is ready.
    Logo,
    /// The provider's name for the sign-in options (shown as a tooltip, never on the tile).
    Label,
    Large,
    Small,
    Link,
}

/// Where a field is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    Hidden,
    Selected,
    Both,
}

pub fn kind(fid: u32) -> Option<Kind> {
    Some(match fid {
        FID_LOGO => Kind::Logo,
        FID_LABEL => Kind::Label,
        FID_TITLE => Kind::Large,
        FID_STATUS | FID_MATCH | FID_PLACE | FID_COUNTDOWN | FID_LINK => Kind::Small,
        FID_NEW_CODE => Kind::Link,
        _ => return None,
    })
}

/// Label LogonUI uses for accessibility.
pub fn label(fid: u32) -> &'static str {
    match fid {
        FID_LOGO => "Sign-in code",
        FID_LABEL | FID_TITLE => text::TITLE,
        FID_STATUS => "Status",
        FID_MATCH => "Match code",
        FID_PLACE => "Company and device",
        FID_COUNTDOWN => "Time left",
        FID_LINK => "Approval address",
        FID_NEW_CODE => text::NEW_CODE,
        _ => "",
    }
}

/// The text a field shows, or `None` when it is hidden.
pub fn string(fid: u32, v: &View) -> Option<String> {
    match fid {
        FID_LABEL | FID_TITLE => Some(text::TITLE.into()),
        FID_STATUS => Some(v.status.clone()),
        FID_MATCH => v.match_code.clone(),
        FID_PLACE => v.place.clone(),
        FID_COUNTDOWN => v.countdown.clone(),
        FID_LINK => v.link.clone(),
        FID_NEW_CODE => v.new_code.then(|| text::NEW_CODE.into()),
        _ => None,
    }
}

pub fn show(fid: u32, v: &View) -> Show {
    match fid {
        FID_LOGO | FID_TITLE => Show::Both,
        FID_LABEL => Show::Hidden,
        FID_STATUS => Show::Selected,
        _ if string(fid, v).is_some() => Show::Selected,
        _ => Show::Hidden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_has_a_kind_and_a_label() {
        for fid in 0..FIELD_COUNT {
            assert!(kind(fid).is_some());
            assert!(!label(fid).is_empty());
        }
        assert!(kind(FIELD_COUNT).is_none());
    }

    #[test]
    fn idle_shows_only_the_status() {
        let v = View {
            status: "x".into(),
            ..View::default()
        };
        for fid in [FID_MATCH, FID_PLACE, FID_COUNTDOWN, FID_LINK, FID_NEW_CODE] {
            assert_eq!(show(fid, &v), Show::Hidden);
        }
        assert_eq!(show(FID_STATUS, &v), Show::Selected);
        assert_eq!(show(FID_LABEL, &v), Show::Hidden);
    }
}
