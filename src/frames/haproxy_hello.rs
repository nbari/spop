use crate::{
    MIN_FRAME_SIZE, SUPPORTED_VERSION, SpopFrame, StatusCode,
    frame::{FramePayload, FrameType, Metadata},
    frames::capabilities::FrameCapabilities,
    types::TypedData,
};
use semver::Version;
use std::{borrow::Cow, collections::HashMap, convert::TryFrom, str::FromStr};

/// Frame HAPROXY-HELLO
///
/// <https://github.com/haproxy/haproxy/blob/master/doc/SPOE.txt#L860>
///
/// ```text
/// 3.2.4. Frame: HAPROXY-HELLO
/// ----------------------------
///
/// This frame is the first one exchanged between HAProxy and an agent, when the
/// connection is established. The payload of this frame is a KV-LIST. STREAM-ID
/// and FRAME-ID are must be set 0.
///
/// Following items are mandatory in the KV-LIST:
///
///   * "supported-versions"    <STRING>
///
///     Last SPOP major versions supported by HAProxy. It is a comma-separated list
///     of versions, following the format "Major.Minor". Spaces must be ignored, if
///     any. When a major version is announced by HAProxy, it means it also support
///     all previous minor versions.
///
///     Example: "2.0, 1.5" means HAProxy supports SPOP 2.0 and 1.0 to 1.5
///
///   * "max-frame-size"    <UINT32>
///
///     This is the maximum size allowed for a frame. The HAPROXY-HELLO frame must
///     be lower or equal to this value.
///
///   * "capabilities"    <STRING>
///
///     This a comma-separated list of capabilities supported by HAProxy. Spaces
///     must be ignored, if any.
///
/// Following optional items can be added in the KV-LIST:
///
///   * "healthcheck"    <BOOLEAN>
///
///     If this item is set to TRUE, then the HAPROXY-HELLO frame is sent during a
///     SPOE health check. When set to FALSE, this item can be ignored.
///
///   * "engine-id"    <STRING>
///
///     This is a uniq string that identify a SPOE engine.
///
/// To finish the HELLO handshake, the agent must return an AGENT-HELLO frame with
/// its supported SPOP version, the lower value between its maximum size allowed
/// for a frame and the HAProxy one and capabilities it supports. If an error
/// occurs or if an incompatibility is detected with the agent configuration, an
/// AGENT-DISCONNECT frame must be returned.
/// ```
#[derive(Debug)]
pub struct HaproxyHello {
    pub supported_versions: Vec<Version>,
    pub max_frame_size: u32,
    pub capabilities: Vec<FrameCapabilities>,
    pub healthcheck: Option<bool>,
    pub engine_id: Option<String>,
}

impl HaproxyHello {
    #[must_use]
    pub fn to_kv_list(&self) -> HashMap<String, TypedData> {
        let mut map = HashMap::new();

        let version_str = self
            .supported_versions
            .iter()
            .map(|v| format!("{}.{}", v.major, v.minor)) // skip patch
            .collect::<Vec<_>>()
            .join(", ");

        map.insert(
            "supported-versions".to_string(),
            TypedData::String(version_str),
        );

        map.insert(
            "max-frame-size".to_string(),
            TypedData::UInt32(self.max_frame_size),
        );

        let caps_string = self
            .capabilities
            .iter()
            .map(|cap| cap.as_str())
            .collect::<Vec<_>>()
            .join(",");
        map.insert("capabilities".to_string(), TypedData::String(caps_string));

        if let Some(healthcheck) = self.healthcheck {
            map.insert("healthcheck".to_string(), TypedData::Bool(healthcheck));
        }

        if let Some(ref engine_id) = self.engine_id {
            map.insert(
                "engine-id".to_string(),
                TypedData::String(engine_id.clone()),
            );
        }

        map
    }
}

#[derive(Debug)]
pub struct HaproxyHelloFrame {
    pub metadata: Metadata,
    pub payload: HaproxyHello,
}

impl HaproxyHello {
    /// Returns the SPOP version to announce in the AGENT-HELLO reply, or `None` if `HAProxy`
    /// announced nothing this crate can speak.
    ///
    /// The spec requires the agent's version to be "lower or equal than one of major versions
    /// announced by `HAProxy`", and a `HAProxy` that announces a major version also supports every
    /// earlier minor version of it. Replying with an unannounced version earns a
    /// HAPROXY-DISCONNECT carrying [`StatusCode::BadVersion`].
    ///
    /// `HAProxy` currently announces only `2.0` — it dropped `1.0` over a frame-flags bug.
    #[must_use]
    pub fn negotiate_version(&self) -> Option<Version> {
        self.supported_versions
            .iter()
            .any(|announced| {
                announced.major == SUPPORTED_VERSION.major && *announced >= SUPPORTED_VERSION
            })
            .then(|| SUPPORTED_VERSION.clone())
    }

    /// Returns the `max-frame-size` to announce in the AGENT-HELLO reply.
    ///
    /// The reply "must be lower or equal to the value in the HAPROXY-HELLO frame", so this is
    /// the smaller of what `HAProxy` offered and `our_limit`.
    ///
    /// # Errors
    ///
    /// Returns [`StatusCode::BadFrameSize`] if either side is below [`MIN_FRAME_SIZE`]; the spec
    /// requires peers to support at least that much and reserves this code for the violation.
    pub fn negotiate_max_frame_size(&self, our_limit: u32) -> Result<u32, StatusCode> {
        if self.max_frame_size < MIN_FRAME_SIZE || our_limit < MIN_FRAME_SIZE {
            return Err(StatusCode::BadFrameSize);
        }

        Ok(self.max_frame_size.min(our_limit))
    }
}

impl SpopFrame for HaproxyHelloFrame {
    fn as_haproxy_hello(&self) -> Option<&HaproxyHello> {
        Some(&self.payload)
    }

    fn frame_type(&self) -> &FrameType {
        &FrameType::HaproxyHello
    }

    fn metadata(&self) -> Cow<'_, Metadata> {
        Cow::Borrowed(&self.metadata)
    }

    fn payload(&self) -> FramePayload<'_> {
        FramePayload::KVList(self.payload.to_kv_list())
    }
}

/// Whether a mandatory HAPROXY-HELLO item is absent or present with the wrong shape.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ItemFault {
    Missing,
    WrongType,
}

/// Why a HAPROXY-HELLO payload was refused.
///
/// The messages are the `String` errors of [`TryFrom<FramePayload>`] for [`HaproxyHello`], which
/// callers may match on, so they stay as they were. [`HelloError::status`] tells which status
/// the agent answers with, as `SpopCodec` reports it in `DecodeError::status`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HelloError {
    #[error("Missing or invalid supported_versions")]
    Versions(ItemFault),
    #[error("Invalid version '{version}': {reason}")]
    VersionSyntax {
        version: String,
        reason: semver::Error,
    },
    #[error("Missing or invalid max_frame_size")]
    MaxFrameSize(ItemFault),
    #[error("Missing or invalid capabilities")]
    Capabilities(ItemFault),
    #[error("Invalid FramePayload type, expected KVList.")]
    NotKvList,
}

impl HelloError {
    /// An absent item has its own status; anything else is a malformed frame.
    pub(crate) const fn status(&self) -> StatusCode {
        match self {
            Self::Versions(ItemFault::Missing) => StatusCode::NoVersion,
            Self::MaxFrameSize(ItemFault::Missing) => StatusCode::NoFrameSize,
            Self::Capabilities(ItemFault::Missing) => StatusCode::NoCapabilities,
            Self::Versions(ItemFault::WrongType)
            | Self::VersionSyntax { .. }
            | Self::MaxFrameSize(ItemFault::WrongType)
            | Self::Capabilities(ItemFault::WrongType)
            | Self::NotKvList => StatusCode::Invalid,
        }
    }
}

impl HaproxyHello {
    /// Checks the mandatory items and builds the typed HELLO.
    ///
    /// Items are checked in a fixed order: versions, max-frame-size, capabilities. A version
    /// string that does not parse is reported last, after the other items.
    pub(crate) fn from_payload(payload: FramePayload<'_>) -> Result<Self, HelloError> {
        let FramePayload::KVList(kv_list) = payload else {
            return Err(HelloError::NotKvList);
        };

        let supported_versions = match kv_list.get("supported-versions") {
            None => return Err(HelloError::Versions(ItemFault::Missing)),
            Some(TypedData::String(v)) => v
                .split(',')
                .map(|s| {
                    let trimmed = s.trim();
                    let padded = if trimmed.matches('.').count() == 1 {
                        format!("{trimmed}.0")
                    } else {
                        trimmed.to_string()
                    };
                    Version::parse(&padded).map_err(|reason| HelloError::VersionSyntax {
                        version: trimmed.to_string(),
                        reason,
                    })
                })
                .collect::<Result<Vec<_>, _>>(),
            Some(_) => return Err(HelloError::Versions(ItemFault::WrongType)),
        };

        let max_frame_size = match kv_list.get("max-frame-size") {
            None => return Err(HelloError::MaxFrameSize(ItemFault::Missing)),
            Some(TypedData::UInt32(val)) => *val,
            Some(_) => return Err(HelloError::MaxFrameSize(ItemFault::WrongType)),
        };

        let capabilities = match kv_list.get("capabilities") {
            None => return Err(HelloError::Capabilities(ItemFault::Missing)),
            Some(TypedData::String(v)) => v
                .split(',')
                .map(str::trim)
                .filter_map(|s| FrameCapabilities::from_str(s).ok())
                .collect::<Vec<FrameCapabilities>>(),
            Some(_) => return Err(HelloError::Capabilities(ItemFault::WrongType)),
        };

        let healthcheck = kv_list.get("healthcheck").and_then(|v| {
            if let TypedData::Bool(val) = v {
                Some(*val)
            } else {
                None
            }
        });

        let engine_id = kv_list.get("engine-id").and_then(|v| {
            if let TypedData::String(val) = v {
                Some(val.clone())
            } else {
                None
            }
        });

        Ok(Self {
            supported_versions: supported_versions?,
            max_frame_size,
            capabilities,
            healthcheck,
            engine_id,
        })
    }
}

impl TryFrom<FramePayload<'_>> for HaproxyHello {
    type Error = String;

    fn try_from(payload: FramePayload) -> Result<Self, Self::Error> {
        Self::from_payload(payload).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use semver::Version;
    use std::any::Any;
    use std::any::TypeId;

    #[test]
    fn test_haproxy_hello_frame() {
        let payload = HaproxyHello {
            supported_versions: vec![Version::new(2, 0, 0), Version::new(1, 5, 0)],
            max_frame_size: 1024,
            capabilities: vec![FrameCapabilities::from_str("pipelining").unwrap()],
            healthcheck: Some(true),
            engine_id: Some("engine-123".to_string()),
        };

        let frame = HaproxyHelloFrame {
            metadata: Metadata::default(),
            payload,
        };

        assert_eq!(frame.frame_type(), &FrameType::HaproxyHello);
        assert_eq!(frame.metadata().stream_id, 0);
        assert_eq!(frame.metadata().frame_id, 0);
        assert!(!frame.metadata().flags.is_fin());
        assert_eq!(
            frame.payload.supported_versions,
            vec![Version::new(2, 0, 0), Version::new(1, 5, 0)]
        );
        assert_eq!(frame.payload.max_frame_size, 1024);
        assert_eq!(
            frame.payload.capabilities,
            vec![FrameCapabilities::from_str("pipelining").unwrap()]
        );
        assert_eq!(frame.payload.healthcheck, Some(true));
        assert_eq!(frame.payload.engine_id, Some("engine-123".to_string()));

        let boxed: Box<HaproxyHelloFrame> = frame.into();
        assert_eq!(boxed.type_id(), TypeId::of::<Box<HaproxyHelloFrame>>());
    }

    #[test]
    fn test_haproxy_hello_frame_conversion() {
        let kv_list = HashMap::from([
            (
                "supported-versions".to_string(),
                TypedData::String("2.0, 1.5".to_string()),
            ),
            ("max-frame-size".to_string(), TypedData::UInt32(1024)),
            (
                "capabilities".to_string(),
                TypedData::String("pipelining".to_string()),
            ),
            ("healthcheck".to_string(), TypedData::Bool(true)),
            (
                "engine-id".to_string(),
                TypedData::String("engine-123".to_string()),
            ),
        ]);

        let payload = FramePayload::KVList(kv_list);
        let haproxy_hello: HaproxyHello = payload.try_into().unwrap();

        assert_eq!(
            haproxy_hello.supported_versions,
            vec![Version::new(2, 0, 0), Version::new(1, 5, 0)]
        );
        assert_eq!(haproxy_hello.max_frame_size, 1024);
        assert_eq!(
            haproxy_hello.capabilities,
            vec![FrameCapabilities::from_str("pipelining").unwrap()]
        );
        assert_eq!(haproxy_hello.healthcheck, Some(true));
        assert_eq!(haproxy_hello.engine_id, Some("engine-123".to_string()));
    }

    /// Mandatory items, each valid, with `(name, value)` replacing or (for `None`) removing one.
    fn hello_items(change: Option<(&str, Option<TypedData>)>) -> FramePayload<'static> {
        let mut kv_list = HashMap::from([
            (
                "supported-versions".to_string(),
                TypedData::String("2.0".to_string()),
            ),
            ("max-frame-size".to_string(), TypedData::UInt32(1024)),
            (
                "capabilities".to_string(),
                TypedData::String("pipelining".to_string()),
            ),
        ]);
        match change {
            Some((name, Some(value))) => {
                kv_list.insert(name.to_string(), value);
            }
            Some((name, None)) => {
                kv_list.remove(name);
            }
            None => {}
        }
        FramePayload::KVList(kv_list)
    }

    fn error_of(payload: FramePayload<'_>) -> String {
        HaproxyHello::try_from(payload).unwrap_err()
    }

    #[test]
    fn try_from_reports_the_error_strings_callers_match_on() {
        assert_eq!(
            error_of(FramePayload::ListOfMessages(&[])),
            "Invalid FramePayload type, expected KVList."
        );

        // Missing and of the wrong type give the same text.
        for change in [
            ("supported-versions", None),
            ("supported-versions", Some(TypedData::UInt32(2))),
        ] {
            assert_eq!(
                error_of(hello_items(Some(change))),
                "Missing or invalid supported_versions"
            );
        }
        for change in [
            ("max-frame-size", None),
            (
                "max-frame-size",
                Some(TypedData::String("1024".to_string())),
            ),
        ] {
            assert_eq!(
                error_of(hello_items(Some(change))),
                "Missing or invalid max_frame_size"
            );
        }
        for change in [
            ("capabilities", None),
            ("capabilities", Some(TypedData::UInt32(1))),
        ] {
            assert_eq!(
                error_of(hello_items(Some(change))),
                "Missing or invalid capabilities"
            );
        }

        let reason = Version::parse("two").unwrap_err();
        assert_eq!(
            error_of(hello_items(Some((
                "supported-versions",
                Some(TypedData::String("two".to_string()))
            )))),
            format!("Invalid version 'two': {reason}")
        );
    }

    #[test]
    fn try_from_reports_an_unparsable_version_last() {
        let FramePayload::KVList(mut kv_list) = hello_items(Some((
            "supported-versions",
            Some(TypedData::String("two".to_string())),
        ))) else {
            unreachable!("hello_items builds a KVList");
        };

        kv_list.remove("capabilities");
        assert_eq!(
            error_of(FramePayload::KVList(kv_list.clone())),
            "Missing or invalid capabilities"
        );

        kv_list.insert("max-frame-size".to_string(), TypedData::Bool(true));
        assert_eq!(
            error_of(FramePayload::KVList(kv_list)),
            "Missing or invalid max_frame_size"
        );
    }
}
