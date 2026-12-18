use super::*;

impl ExtendedConnectRequest {
    /// Convert into an ordered list of HTTP/3 header fields (pseudo-headers first).
    pub fn to_header_fields(&self) -> Vec<(String, String)> {
        let mut fields = Vec::with_capacity(5 + self.headers.len());
        fields.push((":method".to_owned(), self.method.clone()));
        if let Some(ref proto) = self.protocol {
            fields.push((":protocol".to_owned(), proto.clone()));
        }
        if let Some(ref scheme) = self.scheme {
            fields.push((":scheme".to_owned(), scheme.clone()));
        }
        fields.push((":authority".to_owned(), self.authority.clone()));
        fields.push((":path".to_owned(), self.path.clone()));

        for (name, val) in &self.headers {
            if let Ok(s) = val.to_str() {
                fields.push((name.as_str().to_owned(), s.to_owned()));
            }
        }
        fields
    }

    /// Reconstruct an [`ExtendedConnectRequest`] from decoded HTTP/3 header fields.
    pub fn from_header_fields(fields: Vec<(String, String)>) -> Result<Self> {
        let mut method: Option<String> = None;
        let mut protocol: Option<String> = None;
        let mut scheme: Option<String> = None;
        let mut authority: Option<String> = None;
        let mut path: Option<String> = None;
        let mut headers = HeaderMap::new();
        let mut saw_regular = false;

        for (name, value) in fields {
            if name.starts_with(':') {
                if saw_regular {
                    return Err(OxError::Protocol(
                        "HTTP/3 pseudo-header appeared after regular header".into(),
                    ));
                }
                match name.as_str() {
                    ":method" => {
                        if method.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :method pseudo-header".into(),
                            ));
                        }
                    }
                    ":protocol" => {
                        if protocol.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :protocol pseudo-header".into(),
                            ));
                        }
                    }
                    ":scheme" => {
                        if scheme.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :scheme pseudo-header".into(),
                            ));
                        }
                    }
                    ":authority" => {
                        if authority.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :authority pseudo-header".into(),
                            ));
                        }
                    }
                    ":path" => {
                        if path.replace(value).is_some() {
                            return Err(OxError::Protocol("duplicate :path pseudo-header".into()));
                        }
                    }
                    other => {
                        return Err(OxError::Protocol(format!(
                            "unknown HTTP/3 request pseudo-header: {other:?}"
                        )));
                    }
                }
            } else {
                saw_regular = true;
                let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header name: {name:?}"))
                })?;
                let mut hdr_val = HeaderValue::from_str(&value).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header value for {name:?}"))
                })?;
                if hdr_name == "authorization" {
                    if headers.contains_key(&hdr_name) {
                        return Err(OxError::Protocol("duplicate Authorization header".into()));
                    }
                    hdr_val.set_sensitive(true);
                }
                headers.append(hdr_name, hdr_val);
            }
        }

        let method =
            method.ok_or_else(|| OxError::Protocol("missing :method pseudo-header".into()))?;
        let authority = authority.unwrap_or_default();
        let path = path.unwrap_or_default();

        Ok(Self {
            method,
            protocol,
            scheme,
            authority,
            path,
            headers,
        })
    }
}
