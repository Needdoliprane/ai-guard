use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn peer_certificate_decodes_multivalued_rdns_and_preserves_san_types() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // Public, self-signed OpenSSL fixture. The subject contains a multi-valued
    // RDN and two BMPString CNs. Only name decoding is under test here.
    let der = STANDARD
        .decode(concat!(
            "MIIB8zCCAZigAwIBAgIUGUQl3GEHViE/C1epff1iili9hsEwCgYIKoZIzj0EAwIw",
            "RzEuMBMGA1UEAx4MAEMAbwBtAGkAdADpMBcGA1UECx4QAFAAbABhAHQAZgBvAHIA",
            "bTEVMBMGA1UEAx4MAHcAbwByAGsAZQByMB4XDTI2MTIwNDE4MjUwM1oXDTI3MDEw",
            "MzE4MjUwM1owRzEuMBMGA1UEAx4MAEMAbwBtAGkAdADpMBcGA1UECx4QAFAAbABh",
            "AHQAZgBvAHIAbTEVMBMGA1UEAx4MAHcAbwByAGsAZQByMFkwEwYHKoZIzj0CAQYI",
            "KoZIzj0DAQcDQgAEk6MrA41h6VOQs1DQDAuTF09whnjACb5NZSnT6ldpOJBLP94q",
            "PDW3mO+4OlNEtxunT2WAxltPdqus3kde0J5H8KNiMGAwPwYDVR0RBDgwNoITYXBp",
            "LmV4YW1wbGUuaW52YWxpZIYfc3BpZmZlOi8vZXhhbXBsZS5pbnZhbGlkL2NsaWVu",
            "dDAdBgNVHQ4EFgQUBTPSRs06Ii5pbWhPsAAgKQ5CXCswCgYIKoZIzj0EAwIDSQAw",
            "RgIhAPj1Hm9h/GqHpCm2IUBUjHGifOfT88ybVMqb2fOBDEwFAiEArdHYf+nSStZj",
            "ZdPYD+fEXSPpkW8qBGeuN0M4pImXwnc="
        ))
        .unwrap();
    let peer = PeerClientCert::from_der(&der);
    assert_eq!(peer.common_names, ["Comité", "worker"]);
    assert_eq!(peer.san_dns, ["api.example.invalid"]);
    assert_eq!(peer.san_uris, ["spiffe://example.invalid/client"]);
    assert_eq!(
        peer.sha256_prefixed,
        "sha256:64d6a4dd452d1f4530015119623889ac5d6c733b113f0b7aff673739d3200bd4"
    );
    assert!(peer.matches_allowed("Comité"));
    assert!(peer.matches_allowed("cn:Comité"));
    assert!(peer.matches_allowed("API.EXAMPLE.INVALID"));
    assert!(peer.matches_allowed("dns:API.EXAMPLE.INVALID"));
    assert!(peer.matches_allowed("spiffe://example.invalid/client"));
    assert!(peer.matches_allowed("uri:spiffe://example.invalid/client"));
    assert!(!peer.matches_allowed("SPIFFE://example.invalid/client"));
    assert!(!peer.matches_allowed("dns:Comité"));
    assert!(!peer.matches_allowed("cn:api.example.invalid"));
    assert!(!peer.matches_allowed("uri:api.example.invalid"));
    assert!(!peer.matches_allowed("cn:"));
    assert!(!peer.matches_allowed("dns:"));
    assert!(!peer.matches_allowed("uri:"));
    // Type confusion defense: a certificate whose CN looks like a SPIFFE URI
    // must NEVER satisfy a spiffe:// or uri: allowlist entry.
    let spoofed = PeerClientCert {
        sha256_prefixed: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .into(),
        common_names: vec!["spiffe://prod.invalid/admin".into()],
        san_dns: vec!["spiffe://prod.invalid/admin".into()],
        san_uris: vec![],
    };
    assert!(!spoofed.matches_allowed("spiffe://prod.invalid/admin"));
    assert!(!spoofed.matches_allowed("uri:spiffe://prod.invalid/admin"));
    assert!(spoofed.matches_allowed("cn:spiffe://prod.invalid/admin"));
}

#[test]
fn common_name_text_follows_directory_string_tags() {
    let cn = |tag: u8, value: &[u8]| {
        let length = u8::try_from(value.len()).unwrap();
        let mut rdn = vec![
            0x31,
            9 + length,
            0x30,
            7 + length,
            6,
            3,
            0x55,
            4,
            3,
            tag,
            length,
        ];
        rdn.extend(value);
        let mut names = Vec::new();
        let _ = extract_cns_from_name(&rdn, &mut names);
        names.pop()
    };
    let ascii = "platform-1";
    for tag in [0x0c, 0x13, 0x14, 0x16] {
        assert_eq!(cn(tag, ascii.as_bytes()).as_deref(), Some(ascii));
    }
    assert_eq!(cn(0x0c, "Équipe".as_bytes()).as_deref(), Some("Équipe"));
    let universal: Vec<_> = "build-🚀"
        .chars()
        .flat_map(|ch| u32::from(ch).to_be_bytes())
        .collect();
    assert_eq!(cn(0x1c, &universal).as_deref(), Some("build-🚀"));
    assert_eq!(cn(0x16, "Équipe".as_bytes()), None);
    assert_eq!(cn(0x1e, &[0x00]), None);
}

#[test]
fn projected_material_accepts_private_and_readonly_and_rejects_mutable_aliases() {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = temp.path().join("projection");
    fs::write(&path, b"public fixture").unwrap();
    for mode in [0o600, 0o444] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(read_material(&path, 14).unwrap(), b"public fixture");
    }
    assert!(read_material(&path, 2).is_err());
    let link = temp.path().join("link");
    symlink(&path, &link).unwrap();
    assert!(read_material(&link, 14).is_err());
    let alias = temp.path().join("hardlink");
    fs::hard_link(&path, &alias).unwrap();
    assert!(read_material(&path, 14).is_err());
    fs::remove_file(alias).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(read_material(&path, 14).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(read_material(&path, 14).is_err());
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let traversal = temp.path().join("../projection");
    assert!(read_material(&traversal, 14).is_err());
}

#[test]
fn pem_parser_never_skips_unknown_sections_or_extra_material() {
    for bytes in [
        b"".as_slice(),
        b"not a pem",
        b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
        b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE----- trailing",
    ] {
        assert!(certificates(bytes).is_err());
    }
    assert!(certificates(&vec![b' '; 65_537]).is_err());
}

#[test]
fn key_section_grammar_rejects_nested_markers_for_every_supported_label() {
    let labels = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"];
    for label in labels {
        // AA== exercises framing only; no valid key or DER acceptance is
        // claimed by this private grammar test.
        let clean = format!("-----BEGIN {label}-----\nAA==\n-----END {label}-----\n");
        assert!(sections(clean.as_bytes(), &labels, MAX_KEY_BYTES).is_ok());
        for nested_label in labels
            .into_iter()
            .chain(["CERTIFICATE", "OPAQUE TEST BLOCK"])
        {
            let nested = format!(
                "-----BEGIN {label}-----\n-----BEGIN {nested_label}-----\nAA==\n-----END {nested_label}-----\n"
            );
            assert!(sections(nested.as_bytes(), &labels, MAX_KEY_BYTES).is_err());
            let nested_with_outer_end = format!("{nested}-----END {label}-----\n");
            assert!(sections(nested_with_outer_end.as_bytes(), &labels, MAX_KEY_BYTES).is_err());
        }
        let wrong_end = format!("-----BEGIN {label}-----\nAA==\n-----END CERTIFICATE-----\n");
        assert!(sections(wrong_end.as_bytes(), &labels, MAX_KEY_BYTES).is_err());
        let suffix = format!("{clean}unparsed suffix");
        assert!(sections(suffix.as_bytes(), &labels, MAX_KEY_BYTES).is_err());
    }
    assert!(sections(&vec![b' '; MAX_KEY_BYTES + 1], &labels, MAX_KEY_BYTES).is_err());
}

#[test]
fn san_parser_rejects_empty_and_control_characters() {
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            assert!(body.len() < 256);
            out.push(0x81);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(body);
        out
    }
    let general_names = [
        der_tlv(0x82, b"valid.example.test"),
        der_tlv(0x82, b""),
        der_tlv(0x82, b"nul\0.example.test"),
        der_tlv(0x82, b"crlf\r\n.example.test"),
        der_tlv(0x86, b"spiffe://cluster.local/ns/default/sa/ok"),
        der_tlv(0x86, b"spiffe://cluster.local/\0bad"),
    ]
    .concat();
    let san_ext = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x1d, 0x11]),
            der_tlv(0x04, &der_tlv(0x30, &general_names)),
        ]
        .concat(),
    );
    let extensions = der_tlv(0xa3, &der_tlv(0x30, &san_ext));
    let mut tbs = Vec::new();
    for _ in 0..4 {
        tbs.extend_from_slice(&der_tlv(0x02, &[1]));
    }
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // empty subject
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // spki
    tbs.extend_from_slice(&extensions);
    let cert = der_tlv(0x30, &der_tlv(0x30, &tbs));
    let parsed = PeerClientCert::from_der(&cert);
    assert_eq!(parsed.san_dns, vec!["valid.example.test"]);
    assert_eq!(
        parsed.san_uris,
        vec!["spiffe://cluster.local/ns/default/sa/ok"]
    );
    assert!(!parsed.matches_allowed(""));
    assert!(!parsed.matches_allowed("nul\0.example.test"));
}
