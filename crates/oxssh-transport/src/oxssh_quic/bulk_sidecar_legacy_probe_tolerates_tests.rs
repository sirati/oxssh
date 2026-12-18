use super::*;

#[tokio::test]
async fn bulk_sidecar_legacy_probe_tolerates_reset_and_unrecognized_reply() {
    for reply in [false, true] {
        let (local, mut old) = tokio::io::duplex(128);
        let (mut recv, mut send) = tokio::io::split(local);
        let legacy_peer = async move {
            assert!(matches!(
                read_message(&mut old).await.unwrap(),
                OxMessage::ExtensionNegotiate { .. }
            ));
            if reply {
                write_message(
                    &mut old,
                    &OxMessage::ChannelResponse {
                        ok: false,
                        bound_port: None,
                        message: "unsupported".into(),
                    },
                )
                .await
                .unwrap();
            }
            // Legacy peers can also close the stream without a response.
        };
        let request = probe_extensions(&mut send, &mut recv, &[EXT_BULK_TRANSPORT_V1]);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(request, legacy_peer)
        })
        .await
        .expect("legacy peer must not wedge extension negotiation");
        assert_eq!(result, NegotiatedExtensions::default());
    }
}
