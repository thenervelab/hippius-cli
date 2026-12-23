use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use sha2::{Sha256, Sha384};

use super::*;
use crate::app_verify::amd::tests::{PAST, SyntheticAmd, VALID};
use crate::app_verify::digest::tests::synthetic_ovmf;
use crate::seal::grammar::{GuardianEndpoint, encode_guardian_ep_token};
use crate::seal::hpke::derive_x25519_keypair;
use crate::seal::state::ApprovedBootDigests;

const ROOT_HEX: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

fn golden_cmdline(vm_id: &str, mode: KeyMode, pk_hex: &str) -> String {
    let ep = GuardianEndpoint::parse("100.64.0.10:7443").unwrap();
    let ep_tok = encode_guardian_ep_token(&ep);
    format!(
        "ro quiet console=ttyS0,115200 panic=1 ds=nocloud dm-verity.root={ROOT_HEX} \
         boot=hippius-golden systemd.import_credentials=no \
         hippius.lifecycle_key_path=/run/hippius/lifecycle.key \
         hippius.vm_id={vm_id} hippius.key_mode={} hippius.guardian_pk={pk_hex} \
         hippius.guardian_ep={ep_tok}",
        mode.as_wire()
    )
}

fn spawn_one_shot_http(responses: Vec<(&'static str, Vec<u8>)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for (status, payload) in responses {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let mut req_buf = [0_u8; 1024];
            drop(sock.read(&mut req_buf));
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            drop(sock.write_all(head.as_bytes()));
            drop(sock.write_all(&payload));
        }
    });
    format!("http://{addr}")
}

#[test]
fn canonical_cbor_nonce_and_report_data_roundtrip_and_reject_bad_inputs() {
    assert!(guardian_report_data(&[1; 32], "vm-1", &[2; 32], Some(0)).is_err());
    assert!(guardian_report_data(&[1; 32], "", &[2; 32], None).is_err());
    let rd_none = guardian_report_data(&[1; 32], "vm-1", &[2; 32], None).unwrap();
    let rd_v1 = guardian_report_data(&[1; 32], "vm-1", &[2; 32], Some(1)).unwrap();
    assert_ne!(rd_none[..32], rd_v1[..32]);
    assert_eq!(&rd_none[32..], &[2; 32]);

    assert_eq!(builtin_pinned_ovmf_releases().len(), 2);
    let prod_cfg = GuardianEngineConfig::production(
        PathBuf::from("/tmp/seal_state.json"),
        None,
        None,
        Duration::from_secs(5),
    );
    assert_eq!(prod_cfg.pinned_ovmfs.len(), 2);

    let nr = GuardianNonceRequest {
        v: 1,
        vm_id: "vm-1".to_owned(),
    };
    assert_eq!(GuardianNonceRequest::from_cbor(&nr.to_cbor()).unwrap(), nr);
    assert!(
        GuardianNonceRequest::from_cbor(
            &GuardianNonceRequest {
                v: 2,
                vm_id: "vm-1".to_owned(),
            }
            .to_cbor()
        )
        .is_err()
    );
    assert!(
        GuardianNonceRequest::from_cbor(
            &GuardianNonceRequest {
                v: 1,
                vm_id: String::new(),
            }
            .to_cbor()
        )
        .is_err()
    );

    let nresp = GuardianNonceResponse {
        v: 1,
        nonce: [0x42; 32],
    };
    assert_eq!(
        GuardianNonceResponse::from_cbor(&nresp.to_cbor()).unwrap(),
        nresp
    );

    for bad in [
        encode_canonical(&Cbor::Uint(7)).unwrap(),
        encode_canonical(&Cbor::Map(vec![(Cbor::Uint(1), Cbor::Uint(1))])).unwrap(),
        encode_canonical(&Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(1)),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text("vm-1".to_owned()),
            ),
            (Cbor::Text("extra".to_owned()), Cbor::Uint(1)),
        ]))
        .unwrap(),
        encode_canonical(&Cbor::Map(vec![(
            Cbor::Text("v".to_owned()),
            Cbor::Text("1".to_owned()),
        )]))
        .unwrap(),
        encode_canonical(&Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("vm_id".to_owned()), Cbor::Uint(1)),
        ]))
        .unwrap(),
    ] {
        assert!(GuardianNonceRequest::from_cbor(&bad).is_err());
    }
    for bad in [
        encode_canonical(&Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("nonce".to_owned()), Cbor::Text("x".to_owned())),
        ]))
        .unwrap(),
        encode_canonical(&Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("nonce".to_owned()), Cbor::Bytes(vec![1; 10])),
        ]))
        .unwrap(),
    ] {
        assert!(GuardianNonceResponse::from_cbor(&bad).is_err());
    }
}

#[test]
fn canonical_cbor_release_response_denial_and_stamp_types_validate() {
    let vault = UnlockedSealVault::from_master_seed([0x11; 32]);
    let pk_hex = vault.guardian_pubkey_hex();
    let recipe = LaunchRecipe {
        ovmf_sha384: [0xaa; 48],
        kernel_sha256: [0xbb; 32],
        initrd_sha256: [0xcc; 32],
        cmdline: golden_cmdline("vm-1", KeyMode::Customer, &pk_hex),
        vcpus: 2,
        vcpu_type: "EpycGenoa".to_owned(),
        guest_features: 1,
    };
    recipe.validate().unwrap();
    for bad_r in [
        LaunchRecipe {
            cmdline: String::new(),
            ..recipe.clone()
        },
        LaunchRecipe {
            cmdline: "ro\n".to_owned(),
            ..recipe.clone()
        },
        LaunchRecipe {
            vcpus: 0,
            ..recipe.clone()
        },
        LaunchRecipe {
            vcpu_type: "bad type!".to_owned(),
            ..recipe.clone()
        },
    ] {
        assert!(bad_r.validate().is_err());
    }

    let req = GuardianReleaseRequest {
        v: 1,
        vm_id: "vm-1".to_owned(),
        key_mode: KeyMode::Customer,
        nonce: [0x22; 32],
        snp_report: vec![0x33; 64],
        guest_pub: [0x44; 32],
        vcek_chain: Vec::new(),
        launch_recipe: recipe.clone(),
        share_c_version: Some(1),
    };
    assert_eq!(
        GuardianReleaseRequest::from_cbor(&req.to_cbor()).unwrap(),
        req
    );
    for bad_req in [
        GuardianReleaseRequest {
            key_mode: KeyMode::Hippius,
            ..req.clone()
        },
        GuardianReleaseRequest {
            snp_report: Vec::new(),
            ..req.clone()
        },
        GuardianReleaseRequest {
            vcek_chain: vec![0; MAX_VCEK_CHAIN_LEN + 1],
            ..req.clone()
        },
        GuardianReleaseRequest {
            share_c_version: Some(0),
            ..req.clone()
        },
        GuardianReleaseRequest {
            share_c_version: None,
            key_mode: KeyMode::Split,
            ..req.clone()
        },
        GuardianReleaseRequest {
            launch_recipe: LaunchRecipe {
                cmdline: "ro hippius.key_mode=bad".to_owned(),
                ..recipe.clone()
            },
            ..req.clone()
        },
        GuardianReleaseRequest {
            launch_recipe: LaunchRecipe {
                cmdline: "ro quiet".to_owned(),
                ..recipe
            },
            ..req
        },
    ] {
        assert!(bad_req.validate().is_err());
    }
    exercise_response_denial_and_stamp_cbor();
}

fn exercise_response_denial_and_stamp_cbor() {
    let wrapped = GuardianWrapped {
        enc: [1; 32],
        ct: [2; 48],
    };
    let resp = GuardianResponse {
        v: 1,
        vm_id: "vm-1".to_owned(),
        nonce: [3; 32],
        guest_pub_hash: [4; 32],
        key_mode: KeyMode::Customer,
        share_c_version: 1,
        wrapped_share: wrapped.clone(),
        expected_volume_stamp: Some(0),
        stamp_token_wrapped: Some(wrapped),
    };
    assert_eq!(GuardianResponse::from_cbor(&resp.to_cbor()).unwrap(), resp);
    assert!(
        GuardianResponse::from_cbor(
            &GuardianResponse {
                share_c_version: 0,
                ..resp.clone()
            }
            .to_cbor()
        )
        .is_err()
    );
    assert!(
        GuardianResponse::from_cbor(
            &GuardianResponse {
                stamp_token_wrapped: None,
                ..resp
            }
            .to_cbor()
        )
        .is_err()
    );

    let denial = GuardianDenial {
        v: 1,
        vm_id: "vm-1".to_owned(),
        nonce: [3; 32],
        guest_pub_hash: [4; 32],
        reason: GuardianDenyReason::Policy,
    };
    assert_eq!(
        GuardianDenial::from_cbor(&denial.to_cbor()).unwrap(),
        denial
    );

    let sc = GuardianStampConfirm {
        v: 1,
        vm_id: "vm-1".to_owned(),
        target: 1,
        token: [5; 32],
    };
    assert_eq!(GuardianStampConfirm::from_cbor(&sc.to_cbor()).unwrap(), sc);
    assert!(
        GuardianStampConfirm::from_cbor(&GuardianStampConfirm { target: 0, ..sc }.to_cbor())
            .is_err()
    );

    let ack = GuardianStampAck {
        v: 1,
        vm_id: "vm-1".to_owned(),
        target: 1,
        token_hash: [6; 32],
    };
    assert_eq!(GuardianStampAck::from_cbor(&ack.to_cbor()).unwrap(), ack);
    assert!(GuardianStampAck::from_cbor(&GuardianStampAck { target: 0, ..ack }.to_cbor()).is_err());

    let weak_identity = {
        let mut b = [0_u8; 32];
        b[0] = 1;
        b
    };
    let env = SignedGuardianEnvelope {
        body: vec![1, 2, 3],
        sig: [0; 64],
    };
    assert!(!env.verify_domain(&weak_identity, RESP_SIG_DOMAIN));
}

#[test]
fn cbor_nested_map_errors_and_vcpu_model_aliases_covered() {
    assert_eq!(parse_recipe_vcpu_model("EpycMilan"), Some(VcpuModel::Milan));
    assert_eq!(
        parse_recipe_vcpu_model("epyc-genoa-v1"),
        Some(VcpuModel::Genoa)
    );
    assert_eq!(
        parse_recipe_vcpu_model("epyc-turin-v1"),
        Some(VcpuModel::Turin)
    );
    assert_eq!(parse_recipe_vcpu_model("Xeon"), None);

    assert!(LaunchRecipe::from_cbor_item(Cbor::Uint(1)).is_err());
    assert!(LaunchRecipe::from_cbor_item(Cbor::Map(vec![(Cbor::Uint(1), Cbor::Uint(2))])).is_err());
    assert!(GuardianWrapped::from_cbor_item(Cbor::Uint(1), "w").is_err());
    assert!(
        GuardianWrapped::from_cbor_item(Cbor::Map(vec![(Cbor::Uint(1), Cbor::Uint(2))]), "w")
            .is_err()
    );
    let overflow_u32 = encode_canonical(&Cbor::Map(vec![
        (Cbor::Text("v".to_owned()), Cbor::Uint(1)),
        (
            Cbor::Text("vm_id".to_owned()),
            Cbor::Text("vm-1".to_owned()),
        ),
        (
            Cbor::Text("key_mode".to_owned()),
            Cbor::Text("split".to_owned()),
        ),
        (Cbor::Text("nonce".to_owned()), Cbor::Bytes(vec![0; 32])),
        (
            Cbor::Text("guest_pub_hash".to_owned()),
            Cbor::Bytes(vec![0; 32]),
        ),
        (
            Cbor::Text("share_c_version".to_owned()),
            Cbor::Uint(u64::from(u32::MAX) + 1),
        ),
    ]))
    .unwrap();
    assert!(GuardianResponse::from_cbor(&overflow_u32).is_err());
}

struct ProtoFixture {
    vault: UnlockedSealVault,
    amd: SyntheticAmd,
    ovmf: Vec<u8>,
    ovmf_sha384: [u8; 48],
    state_path: PathBuf,
    cache_dir: PathBuf,
    guest_sk: [u8; 32],
    guest_pub: [u8; 32],
    cmdline: String,
    binding: GuardianBinding,
    measurement: [u8; 48],
}

impl ProtoFixture {
    fn make_req(
        &self,
        nonce: [u8; 32],
        ver: Option<u32>,
        vcek_chain: Vec<u8>,
    ) -> GuardianReleaseRequest {
        let rd = guardian_report_data(&nonce, "vm-1", &self.guest_pub, ver).unwrap();
        let report = self.amd.sign_report(self.measurement, rd, 0x3_0000, 0);
        GuardianReleaseRequest {
            v: 1,
            vm_id: "vm-1".to_owned(),
            key_mode: KeyMode::Customer,
            nonce,
            snp_report: report,
            guest_pub: self.guest_pub,
            vcek_chain,
            launch_recipe: LaunchRecipe {
                ovmf_sha384: self.ovmf_sha384,
                kernel_sha256: [0x11; 32],
                initrd_sha256: [0x22; 32],
                cmdline: self.cmdline.clone(),
                vcpus: 2,
                vcpu_type: "EpycGenoa".to_owned(),
                guest_features: 1,
            },
            share_c_version: ver,
        }
    }
}

fn issue_nonce(eng: &mut LocalGuardianEngine<'_>, vm: &str) -> [u8; 32] {
    let cbor = GuardianNonceRequest {
        v: 1,
        vm_id: vm.to_owned(),
    }
    .to_cbor();
    let (st, body, _) = eng.handle_request(Some(vm), GUARDIAN_NONCE_PATH, &cbor);
    assert_eq!(st, 200);
    GuardianNonceResponse::from_cbor(&body).unwrap().nonce
}

#[test]
fn full_six_gate_engine_verifies_customer_and_split_releases_and_rejects_every_tamper() {
    let dir = std::env::temp_dir().join(format!("hippius-seal-proto-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let state_path = crate::seal::state::default_state_path(Some(dir.clone())).unwrap();
    let cache_dir = state_path.parent().unwrap().join("cache");

    let vault = UnlockedSealVault::from_master_seed([0x77; 32]);
    let pk_hex = vault.guardian_pubkey_hex();
    let amd = SyntheticAmd::new(Product::Genoa);
    let ovmf = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
    let ovmf_sha384: [u8; 48] = Sha384::digest(&ovmf).into();
    let (guest_sk, guest_pub) = derive_x25519_keypair(b"guest-ephemeral-key-1");
    let cmdline = golden_cmdline("vm-1", KeyMode::Customer, &pk_hex);
    let binding = GuardianBinding::from_cmdline(&cmdline).unwrap().unwrap();
    let measurement = launch_digest(&DigestInputs {
        ovmf: &ovmf,
        kernel_sha256: [0x11; 32],
        initrd_sha256: [0x22; 32],
        cmdline: &cmdline,
        vcpus: 2,
        vcpu_model: VcpuModel::Genoa,
        guest_features: 1,
    })
    .unwrap();
    let fx = ProtoFixture {
        vault,
        amd,
        ovmf,
        ovmf_sha384,
        state_path,
        cache_dir,
        guest_sk: *guest_sk,
        guest_pub,
        cmdline,
        binding,
        measurement,
    };

    exercise_engine_happy_and_cache_paths(&fx);
    exercise_gate_denials(&fx);
    exercise_reply_tampering_and_split_mode(&fx);
    exercise_remaining_protocol_edge_cases(&fx);

    drop(std::fs::remove_dir_all(&dir));
}

fn exercise_remaining_protocol_edge_cases(fx: &ProtoFixture) {
    let denied_rep = OpenedGuardianReply::Denied(GuardianDenyReason::Rate);
    assert!(denied_rep.m2_stamp().is_none());
    assert_ne!(format!("{denied_rep:?}"), "");
    // Non-curve Ed25519 point (y = 2 has x^2 = 3 / (4d + 1), find first byte not on curve).
    let env = SignedGuardianEnvelope {
        body: vec![1],
        sig: [0; 64],
    };
    for y0 in 2_u8..50 {
        let mut pt = [0_u8; 32];
        pt[0] = y0;
        assert!(!env.verify_domain(&pt, RESP_SIG_DOMAIN));
    }

    // Tampered HPKE ciphertext inside valid signed GuardianResponse.
    let n = [0x44; 32];
    let req = fx.make_req(n, Some(1), fx.amd.vcek_der.clone());
    let bad_hpke_resp = GuardianResponse {
        v: 1,
        vm_id: "vm-1".to_owned(),
        nonce: n,
        guest_pub_hash: guest_pub_hash(&fx.guest_pub),
        key_mode: KeyMode::Customer,
        share_c_version: 1,
        wrapped_share: GuardianWrapped {
            enc: fx.guest_pub,
            ct: [0x99; 48],
        },
        expected_volume_stamp: Some(1),
        stamp_token_wrapped: Some(GuardianWrapped {
            enc: fx.guest_pub,
            ct: [0x88; 48],
        }),
    };
    let body = bad_hpke_resp.to_cbor();
    let signed = SignedGuardianEnvelope {
        sig: fx.vault.sign_with_domain(RESP_SIG_DOMAIN, &body),
        body,
    };
    assert!(open_guardian_reply(&signed.to_cbor(), &fx.binding, &req, &fx.guest_sk).is_err());

    // Unpinned OVMF when ovmf_override is None.
    let mut eng_unpinned = LocalGuardianEngine::new(
        &fx.vault,
        GuardianEngineConfig {
            state_path: fx.state_path.clone(),
            cache_dir: None,
            ovmf_override: None,
            pinned_ovmfs: Vec::new(),
            roots: fx.amd.roots.clone(),
            kds_base_url: "http://127.0.0.1:9".to_owned(),
            fetch_timeout: Duration::from_millis(50),
        },
    );
    let nu = issue_nonce(&mut eng_unpinned, "vm-1");
    let ru = fx.make_req(nu, Some(1), fx.amd.vcek_der.clone());
    let (stu, bu, _) = eng_unpinned.handle_request(None, GUARDIAN_RELEASE_PATH, &ru.to_cbor());
    assert_eq!(stu, 403);
    assert!(matches!(
        open_guardian_reply(&bu, &fx.binding, &ru, &fx.guest_sk).unwrap(),
        OpenedGuardianReply::Denied(GuardianDenyReason::ReleaseNotPinned)
    ));
    exercise_stamp_409_and_state_503(fx);
}

fn exercise_stamp_409_and_state_503(fx: &ProtoFixture) {
    let mut eng_ok = make_override_engine(fx, &fx.state_path);
    let n_c = issue_nonce(&mut eng_ok, "vm-1");
    let r_c = fx.make_req(n_c, Some(1), fx.amd.vcek_der.clone());
    let (_, b_c, _) = eng_ok.handle_request(None, GUARDIAN_RELEASE_PATH, &r_c.to_cbor());
    let (_, tok) = open_guardian_reply(&b_c, &fx.binding, &r_c, &fx.guest_sk)
        .unwrap()
        .m2_stamp()
        .unwrap();
    SealStateFile::transact(&fx.state_path, |st| {
        st.vms.get_mut("vm-1").unwrap().confirmed_stamp = 99;
        Ok(())
    })
    .unwrap();
    let sc = GuardianStampConfirm {
        v: 1,
        vm_id: "vm-1".to_owned(),
        target: 2,
        token: tok,
    };
    assert_eq!(
        eng_ok
            .handle_request(None, GUARDIAN_STAMP_CONFIRM_PATH, &sc.to_cbor())
            .0,
        409
    );

    let blocker = fx.state_path.parent().unwrap().join("not-a-dir");
    std::fs::write(&blocker, b"x").unwrap();
    let mut eng_503 = make_override_engine(fx, &blocker.join("seal_state.json"));
    let n_503 = issue_nonce(&mut eng_503, "vm-1");
    let r_503 = fx.make_req(n_503, Some(1), fx.amd.vcek_der.clone());
    assert_eq!(
        eng_503
            .handle_request(None, GUARDIAN_RELEASE_PATH, &r_503.to_cbor())
            .0,
        503
    );
    assert_eq!(
        eng_503
            .handle_request(None, GUARDIAN_STAMP_CONFIRM_PATH, &sc.to_cbor())
            .0,
        503
    );
}

fn exercise_engine_happy_and_cache_paths(fx: &ProtoFixture) {
    let ovmf_url_base = spawn_one_shot_http(vec![
        ("404 Not Found", Vec::new()),
        ("200 OK", vec![0x99; 4096]),
        ("200 OK", fx.ovmf.clone()),
    ]);
    let kds_url = spawn_one_shot_http(vec![("200 OK", fx.amd.vcek_der.clone())]);

    let mut engine = LocalGuardianEngine::new(
        &fx.vault,
        GuardianEngineConfig {
            state_path: fx.state_path.clone(),
            cache_dir: Some(fx.cache_dir.clone()),
            ovmf_override: None,
            pinned_ovmfs: vec![PinnedOvmfRelease {
                label: "test-ovmf".to_owned(),
                sha256_hex: hex(&Sha256::digest(&fx.ovmf)),
                sha384_hex: hex(&fx.ovmf_sha384),
                url: format!("{ovmf_url_base}/ovmf.fd"),
            }],
            roots: fx.amd.roots.clone(),
            kds_base_url: kds_url.clone(),
            fetch_timeout: Duration::from_secs(3),
        },
    );
    assert!(format!("{engine:?}").contains(&fx.vault.guardian_pubkey_hex()));
    exercise_http_status_guards(&mut engine);

    for _ in 0..2 {
        let n = issue_nonce(&mut engine, "vm-1");
        let r = fx.make_req(n, None, fx.amd.vcek_der.clone());
        let (st, reply, _) =
            engine.handle_request(Some("vm-1"), GUARDIAN_RELEASE_PATH, &r.to_cbor());
        assert_eq!(st, 403);
        assert!(matches!(
            open_guardian_reply(&reply, &fx.binding, &r, &fx.guest_sk).unwrap(),
            OpenedGuardianReply::Denied(GuardianDenyReason::ReleaseNotPinned)
        ));
    }

    let n_ok = issue_nonce(&mut engine, "vm-1");
    let req_ok = fx.make_req(n_ok, None, Vec::new());
    assert_eq!(
        engine
            .handle_request(Some("vm-other"), GUARDIAN_RELEASE_PATH, &req_ok.to_cbor())
            .0,
        403
    );
    let (st, reply, ev) =
        engine.handle_request(Some("vm-1"), GUARDIAN_RELEASE_PATH, &req_ok.to_cbor());
    assert_eq!(st, 200);
    assert!(matches!(ev, Some(GuardianEvent::Released { .. })));
    let opened = open_guardian_reply(&reply, &fx.binding, &req_ok, &fx.guest_sk).unwrap();
    assert_ne!(format!("{opened:?}"), "");
    let OpenedGuardianReply::Released {
        share_c,
        share_c_version,
        m2_stamp,
    } = opened
    else {
        panic!("expected Released");
    };
    assert_eq!(*share_c, *fx.vault.derive_share_c("vm-1", 1).unwrap());
    assert_eq!(share_c_version, 1);
    let (expected_e, stamp_token) = m2_stamp.unwrap();
    assert_eq!(expected_e, 0);

    // Replay of consumed nonce fails with BadNonce.
    let (st_rep, rep_body, _) =
        engine.handle_request(Some("vm-1"), GUARDIAN_RELEASE_PATH, &req_ok.to_cbor());
    assert_eq!(st_rep, 403);
    assert!(matches!(
        open_guardian_reply(&rep_body, &fx.binding, &req_ok, &fx.guest_sk).unwrap(),
        OpenedGuardianReply::Denied(GuardianDenyReason::BadNonce)
    ));

    exercise_stamp_confirm_and_disk_cache(fx, &mut engine, *stamp_token, kds_url);
}

fn exercise_http_status_guards(engine: &mut LocalGuardianEngine<'_>) {
    let oversized = vec![0_u8; GUARDIAN_MAX_REQUEST_BYTES + 1];
    assert_eq!(engine.handle_request(None, "/v1/other", b"").0, 403);
    assert_eq!(
        engine
            .handle_request(None, GUARDIAN_NONCE_PATH, &oversized)
            .0,
        413
    );
    for path in [
        GUARDIAN_NONCE_PATH,
        GUARDIAN_RELEASE_PATH,
        GUARDIAN_STAMP_CONFIRM_PATH,
    ] {
        assert_eq!(engine.handle_request(None, path, b"bad").0, 400);
    }
    let nonce_req_cbor = GuardianNonceRequest {
        v: 1,
        vm_id: "vm-1".to_owned(),
    }
    .to_cbor();
    assert_eq!(
        engine
            .handle_request(Some("vm-other"), GUARDIAN_NONCE_PATH, &nonce_req_cbor)
            .0,
        403
    );
    assert_eq!(
        engine
            .handle_nonce_with(None, &nonce_req_cbor, &mut || Err("rng".to_owned()))
            .0,
        503
    );
}

fn exercise_stamp_confirm_and_disk_cache(
    fx: &ProtoFixture,
    engine: &mut LocalGuardianEngine<'_>,
    stamp_token: [u8; 32],
    closed_kds_url: String,
) {
    let confirm = GuardianStampConfirm {
        v: 1,
        vm_id: "vm-1".to_owned(),
        target: 1,
        token: stamp_token,
    };
    assert_eq!(
        engine
            .handle_request(
                Some("vm-other"),
                GUARDIAN_STAMP_CONFIRM_PATH,
                &confirm.to_cbor(),
            )
            .0,
        403
    );
    let (st_ack, ack_bytes, ack_ev) = engine.handle_request(
        Some("vm-1"),
        GUARDIAN_STAMP_CONFIRM_PATH,
        &confirm.to_cbor(),
    );
    assert_eq!(st_ack, 200);
    assert!(matches!(
        &ack_ev,
        Some(GuardianEvent::StampConfirmed {
            vm_id,
            volume_stamp: 1,
            share_c_version: 1,
            ..
        }) if vm_id == "vm-1"
    ));
    let verified_ack =
        verify_stamp_ack(&ack_bytes, &fx.vault.guardian_pubkey_bytes(), &confirm).unwrap();
    assert_eq!(verified_ack.target, 1);
    assert!(verify_stamp_ack(&ack_bytes, &[0x11; 32], &confirm).is_err());
    let wrong_confirm = GuardianStampConfirm {
        target: 2,
        ..confirm
    };
    assert!(
        verify_stamp_ack(
            &ack_bytes,
            &fx.vault.guardian_pubkey_bytes(),
            &wrong_confirm
        )
        .is_err()
    );
    assert_eq!(
        engine
            .handle_request(
                Some("vm-1"),
                GUARDIAN_STAMP_CONFIRM_PATH,
                &wrong_confirm.to_cbor(),
            )
            .0,
        403
    );

    let mut engine2 = LocalGuardianEngine::new(
        &fx.vault,
        GuardianEngineConfig {
            state_path: fx.state_path.clone(),
            cache_dir: Some(fx.cache_dir.clone()),
            ovmf_override: None,
            pinned_ovmfs: vec![PinnedOvmfRelease {
                label: "test-ovmf".to_owned(),
                sha256_hex: hex(&Sha256::digest(&fx.ovmf)),
                sha384_hex: hex(&fx.ovmf_sha384),
                url: "http://127.0.0.1:9/unreachable".to_owned(),
            }],
            roots: fx.amd.roots.clone(),
            kds_base_url: closed_kds_url,
            fetch_timeout: Duration::from_millis(100),
        },
    );
    let n2 = issue_nonce(&mut engine2, "vm-1");
    let req2 = fx.make_req(n2, Some(1), Vec::new());
    assert_eq!(
        engine2
            .handle_request(Some("vm-1"), GUARDIAN_RELEASE_PATH, &req2.to_cbor())
            .0,
        200
    );
}

fn make_override_engine<'a>(fx: &'a ProtoFixture, state_path: &Path) -> LocalGuardianEngine<'a> {
    LocalGuardianEngine::new(
        &fx.vault,
        GuardianEngineConfig {
            state_path: state_path.to_path_buf(),
            cache_dir: None,
            ovmf_override: Some(fx.ovmf.clone()),
            pinned_ovmfs: Vec::new(),
            roots: fx.amd.roots.clone(),
            kds_base_url: "http://127.0.0.1:9".to_owned(),
            fetch_timeout: Duration::from_millis(50),
        },
    )
}

type CaseFn<'a> = Box<dyn FnOnce(&mut GuardianReleaseRequest) + 'a>;

fn exercise_gate_denials(fx: &ProtoFixture) {
    let mut eng = make_override_engine(fx, &fx.state_path);
    let pk_hex = fx.vault.guardian_pubkey_hex();
    let meas = fx.measurement;
    let amd = &fx.amd;
    let cmdline = &fx.cmdline;

    let mut cases = build_policy_and_measurement_denials(amd, meas, &pk_hex, cmdline);
    cases.extend(build_report_chain_and_tcb_denials(amd, meas));

    let mut full_chain = fx.amd.vcek_der.clone();
    full_chain.extend_from_slice(&fx.amd.ask_der);
    for (mutate, want_reason) in cases.drain(..) {
        let n = issue_nonce(&mut eng, "vm-1");
        let mut req = fx.make_req(n, Some(1), full_chain.clone());
        mutate(&mut req);
        let (st, body, _) = eng.handle_request(None, GUARDIAN_RELEASE_PATH, &req.to_cbor());
        assert_eq!(st, 403);
        let got = open_guardian_reply(&body, &fx.binding, &req, &fx.guest_sk).unwrap();
        assert!(
            matches!(got, OpenedGuardianReply::Denied(r) if r == want_reason),
            "expected {want_reason:?}, got {got:?}"
        );
    }
}

fn build_policy_and_measurement_denials<'a>(
    amd: &'a SyntheticAmd,
    meas: [u8; 48],
    pk_hex: &'a str,
    cmdline: &'a str,
) -> Vec<(CaseFn<'a>, GuardianDenyReason)> {
    vec![
        (
            Box::new(move |r| {
                r.share_c_version = None;
                let rd = guardian_report_data(&r.nonce, "vm-1", &r.guest_pub, None).unwrap();
                r.snp_report = amd.sign_report(meas, rd, 0x3_0000, 0);
            }),
            GuardianDenyReason::AwaitingApproval,
        ),
        (
            Box::new(|r| r.launch_recipe.kernel_sha256 = [0xee; 32]),
            GuardianDenyReason::MeasurementMismatch,
        ),
        (
            Box::new(|r| r.launch_recipe.vcpu_type = "UnknownCpu".to_owned()),
            GuardianDenyReason::MeasurementMismatch,
        ),
        (
            Box::new(move |r| {
                r.launch_recipe.cmdline = golden_cmdline("vm-other", KeyMode::Customer, pk_hex);
            }),
            GuardianDenyReason::MeasurementMismatch,
        ),
        (
            Box::new(|r| {
                r.launch_recipe.cmdline =
                    golden_cmdline("vm-1", KeyMode::Customer, &"aa".repeat(32));
            }),
            GuardianDenyReason::MeasurementMismatch,
        ),
        (
            Box::new(move |r| r.launch_recipe.cmdline = format!("{cmdline} foo=bar")),
            GuardianDenyReason::MeasurementMismatch,
        ),
        (
            Box::new(move |r| r.launch_recipe.cmdline = cmdline.replace("panic=1", "panic=0")),
            GuardianDenyReason::Policy,
        ),
        (
            Box::new(|r| r.launch_recipe.guest_features = 0x99),
            GuardianDenyReason::Policy,
        ),
        (
            Box::new(move |r| {
                let rd = guardian_report_data(&r.nonce, "vm-1", &r.guest_pub, Some(1)).unwrap();
                r.snp_report = amd.sign_report(meas, rd, 0x3_0000 | POLICY_DEBUG_BIT, 0);
            }),
            GuardianDenyReason::Policy,
        ),
        (
            Box::new(move |r| {
                let rd = guardian_report_data(&r.nonce, "vm-1", &r.guest_pub, Some(1)).unwrap();
                r.snp_report = amd.sign_report(meas, rd, 0x3_0000, 1);
            }),
            GuardianDenyReason::Policy,
        ),
    ]
}

fn build_report_chain_and_tcb_denials(
    amd: &SyntheticAmd,
    meas: [u8; 48],
) -> Vec<(CaseFn<'_>, GuardianDenyReason)> {
    let past = SyntheticAmd::valid_in(Product::Genoa, [VALID, VALID, PAST]);
    vec![
        (
            Box::new(move |r| {
                let rd = guardian_report_data(&r.nonce, "vm-1", &r.guest_pub, Some(1)).unwrap();
                r.snp_report = past.sign_report(meas, rd, 0x3_0000, 0);
                r.vcek_chain = [past.vcek_der, past.ask_der].concat();
            }),
            GuardianDenyReason::BadChain,
        ),
        (
            Box::new(move |r| r.snp_report = amd.sign_report(meas, [0xff; 64], 0x3_0000, 0)),
            GuardianDenyReason::BadReport,
        ),
        (
            Box::new(move |r| {
                r.guest_pub = [0; 32];
                let rd = guardian_report_data(&r.nonce, "vm-1", &[0; 32], Some(1)).unwrap();
                r.snp_report = amd.sign_report(meas, rd, 0x3_0000, 0);
            }),
            GuardianDenyReason::BadReport,
        ),
        (
            Box::new(|r| r.snp_report[0x10] ^= 0xff),
            GuardianDenyReason::BadReport,
        ),
        (
            Box::new(|r| r.snp_report = vec![0; 100]),
            GuardianDenyReason::BadReport,
        ),
        (
            Box::new(move |r| {
                r.snp_report[0x180] = 250;
                amd.resign(&mut r.snp_report);
            }),
            GuardianDenyReason::Tcb,
        ),
        (
            Box::new(|r| r.vcek_chain = vec![0x02, 0x01, 0x00]),
            GuardianDenyReason::BadChain,
        ),
        (
            Box::new(move |r| r.vcek_chain = amd.vcek_der.repeat(4)),
            GuardianDenyReason::BadChain,
        ),
        (
            Box::new(|r| r.vcek_chain = Vec::new()),
            GuardianDenyReason::BadChain,
        ),
        (
            Box::new(|r| r.launch_recipe.ovmf_sha384 = [0x99; 48]),
            GuardianDenyReason::ReleaseNotPinned,
        ),
    ]
}

fn exercise_reply_tampering_and_split_mode(fx: &ProtoFixture) {
    let mut eng = make_override_engine(fx, &fx.state_path);
    let n = issue_nonce(&mut eng, "vm-1");
    let req = fx.make_req(n, Some(1), fx.amd.vcek_der.clone());
    let mut bad_env = SignedGuardianEnvelope {
        body: req.to_cbor(),
        sig: [0; 64],
    };
    assert!(open_guardian_reply(&bad_env.to_cbor(), &fx.binding, &req, &fx.guest_sk).is_err());

    let wrong_echo_denial = GuardianDenial {
        v: 1,
        vm_id: "vm-2".to_owned(),
        nonce: req.nonce,
        guest_pub_hash: guest_pub_hash(&req.guest_pub),
        reason: GuardianDenyReason::Rate,
    };
    bad_env.body = wrong_echo_denial.to_cbor();
    bad_env.sig = fx.vault.sign_with_domain(DENY_SIG_DOMAIN, &bad_env.body);
    assert!(open_guardian_reply(&bad_env.to_cbor(), &fx.binding, &req, &fx.guest_sk).is_err());

    let wrong_echo_resp = GuardianResponse {
        v: 1,
        vm_id: "vm-2".to_owned(),
        nonce: req.nonce,
        guest_pub_hash: guest_pub_hash(&req.guest_pub),
        key_mode: KeyMode::Customer,
        share_c_version: 1,
        wrapped_share: GuardianWrapped {
            enc: [0; 32],
            ct: [0; 48],
        },
        expected_volume_stamp: Some(0),
        stamp_token_wrapped: Some(GuardianWrapped {
            enc: [0; 32],
            ct: [0; 48],
        }),
    };
    bad_env.body = wrong_echo_resp.to_cbor();
    bad_env.sig = fx.vault.sign_with_domain(RESP_SIG_DOMAIN, &bad_env.body);
    assert!(open_guardian_reply(&bad_env.to_cbor(), &fx.binding, &req, &fx.guest_sk).is_err());

    let split_cmd = golden_cmdline("vm-split", KeyMode::Split, &fx.vault.guardian_pubkey_hex());
    let split_bind = GuardianBinding::from_cmdline(&split_cmd).unwrap().unwrap();
    let split_meas = launch_digest(&DigestInputs {
        ovmf: &fx.ovmf,
        kernel_sha256: [0x11; 32],
        initrd_sha256: [0x22; 32],
        cmdline: &split_cmd,
        vcpus: 2,
        vcpu_model: VcpuModel::Genoa,
        guest_features: 1,
    })
    .unwrap();
    let sn = issue_nonce(&mut eng, "vm-split");
    let srd = guardian_report_data(&sn, "vm-split", &fx.guest_pub, None).unwrap();
    let sreq = GuardianReleaseRequest {
        v: 1,
        vm_id: "vm-split".to_owned(),
        key_mode: KeyMode::Split,
        nonce: sn,
        snp_report: fx.amd.sign_report(split_meas, srd, 0x3_0000, 0),
        guest_pub: fx.guest_pub,
        vcek_chain: fx.amd.vcek_der.clone(),
        launch_recipe: LaunchRecipe {
            ovmf_sha384: fx.ovmf_sha384,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: split_cmd,
            vcpus: 2,
            vcpu_type: "EpycGenoa".to_owned(),
            guest_features: 1,
        },
        share_c_version: None,
    };
    let (sst, sbody, _) = eng.handle_request(None, GUARDIAN_RELEASE_PATH, &sreq.to_cbor());
    assert_eq!(sst, 200);
    let OpenedGuardianReply::Released { m2_stamp, .. } =
        open_guardian_reply(&sbody, &split_bind, &sreq, &fx.guest_sk).unwrap()
    else {
        panic!("expected split release");
    };
    assert!(m2_stamp.is_none());

    for _ in 1..MAX_OUTSTANDING_NONCES {
        let _ = issue_nonce(&mut eng, "vm-1");
    }
    let cap_cbor = GuardianNonceRequest {
        v: 1,
        vm_id: "vm-1".to_owned(),
    }
    .to_cbor();
    assert_eq!(
        eng.handle_request(None, GUARDIAN_NONCE_PATH, &cap_cbor).0,
        429
    );
}

fn unhex_vec(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn unhex_arr<const N: usize>(s: &str) -> [u8; N] {
    unhex_vec(s).try_into().unwrap()
}

#[test]
fn official_hippius_compute_protocol_vectors_v1_match_byte_for_byte() {
    use crate::seal::vault::combine_kek;
    use ed25519_dalek::SigningKey;

    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors_v1.json")).expect("parse vectors_v1.json");
    assert_eq!(v["wire_version"], 1);

    let vm_id = v["inputs"]["vm_id"].as_str().unwrap();
    let gk_seed = unhex_arr::<32>(v["inputs"]["guardian_ed25519_seed_hex"].as_str().unwrap());
    let gk_sk = SigningKey::from_bytes(&gk_seed);
    let gk_pk: [u8; 32] = gk_sk.verifying_key().to_bytes();
    assert_eq!(
        hex(&gk_pk),
        v["inputs"]["guardian_ed25519_pubkey_hex"].as_str().unwrap()
    );

    let guest_sk = unhex_arr::<32>(v["inputs"]["guest_x25519_secret_hex"].as_str().unwrap());
    let guest_pub = unhex_arr::<32>(v["inputs"]["guest_x25519_pub_hex"].as_str().unwrap());
    assert_eq!(
        hex(&crate::seal::hpke::x25519_public_from_secret(&guest_sk)),
        hex(&guest_pub)
    );
    assert_eq!(
        hex(&guest_pub_hash(&guest_pub)),
        v["inputs"]["guest_pub_sha256_hex"].as_str().unwrap()
    );

    let nonce = unhex_arr::<32>(v["inputs"]["nonce_hex"].as_str().unwrap());
    let share_c = unhex_arr::<32>(v["inputs"]["share_c_hex"].as_str().unwrap());

    // 1. combine_kek_customer
    let kek = combine_kek(KeyMode::Customer, None, Some(&share_c), vm_id).unwrap();
    assert_eq!(
        hex(&*kek),
        v["combine_kek_customer"]["kek_hex"].as_str().unwrap()
    );

    // 2. nonce_exchange
    let nreq = GuardianNonceRequest {
        v: 1,
        vm_id: vm_id.to_owned(),
    };
    assert_eq!(
        hex(&nreq.to_cbor()),
        v["nonce_exchange"]["request"]["cbor_hex"].as_str().unwrap()
    );
    let nresp = GuardianNonceResponse { v: 1, nonce };
    assert_eq!(
        hex(&nresp.to_cbor()),
        v["nonce_exchange"]["response"]["cbor_hex"]
            .as_str()
            .unwrap()
    );

    // 3. report_data (None and Some(1))
    assert_eq!(
        hex(&guardian_report_data(&nonce, vm_id, &guest_pub, None).unwrap()),
        v["report_data"]["share_c_version_none_hex"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        hex(&guardian_report_data(&nonce, vm_id, &guest_pub, Some(1)).unwrap()),
        v["report_data"]["share_c_version_1_hex"].as_str().unwrap()
    );

    // 4. HPKE & SignedGuardianResponse
    verify_official_response_denial_and_stamp_vectors(
        &v,
        (&gk_sk, &gk_pk),
        (&guest_sk, &guest_pub),
    );
}

fn verify_official_response_denial_and_stamp_vectors(
    v: &serde_json::Value,
    (gk_sk, gk_pk): (&ed25519_dalek::SigningKey, &[u8; 32]),
    (guest_sk, guest_pub): (&[u8; 32], &[u8; 32]),
) {
    use crate::seal::hpke::{single_shot_open, single_shot_seal_deterministic};
    use ed25519_dalek::Signer as _;

    let vm_id = v["inputs"]["vm_id"].as_str().unwrap();
    let nonce = unhex_arr::<32>(v["inputs"]["nonce_hex"].as_str().unwrap());
    let share_c = unhex_arr::<32>(v["inputs"]["share_c_hex"].as_str().unwrap());
    let stamp_tok = unhex_arr::<32>(v["inputs"]["stamp_token_hex"].as_str().unwrap());

    let aad = unhex_vec(v["hpke"]["aad_hex"].as_str().unwrap());
    let (sk_e_share, _) = derive_x25519_keypair(&unhex_arr::<32>(
        v["hpke"]["share"]["ephemeral_ikm_hex"].as_str().unwrap(),
    ));
    let (enc_s, ct_s) =
        single_shot_seal_deterministic(guest_pub, &sk_e_share, SHARE_HPKE_INFO, &share_c, &aad)
            .unwrap();
    assert_eq!(hex(&enc_s), v["hpke"]["share"]["enc_hex"].as_str().unwrap());
    assert_eq!(hex(&ct_s), v["hpke"]["share"]["ct_hex"].as_str().unwrap());
    assert_eq!(
        &*single_shot_open(guest_sk, &enc_s, SHARE_HPKE_INFO, &ct_s, &aad).unwrap(),
        &share_c
    );

    let (sk_e_tok, _) = derive_x25519_keypair(&unhex_arr::<32>(
        v["hpke"]["stamp_token"]["ephemeral_ikm_hex"]
            .as_str()
            .unwrap(),
    ));
    let (enc_t, ct_t) = single_shot_seal_deterministic(
        guest_pub,
        &sk_e_tok,
        STAMP_TOKEN_HPKE_INFO,
        &stamp_tok,
        &aad,
    )
    .unwrap();
    assert_eq!(
        hex(&enc_t),
        v["hpke"]["stamp_token"]["enc_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex(&ct_t),
        v["hpke"]["stamp_token"]["ct_hex"].as_str().unwrap()
    );

    let resp = GuardianResponse {
        v: 1,
        vm_id: vm_id.to_owned(),
        nonce,
        guest_pub_hash: guest_pub_hash(guest_pub),
        key_mode: KeyMode::Customer,
        share_c_version: 1,
        wrapped_share: GuardianWrapped {
            enc: enc_s,
            ct: ct_s.try_into().unwrap(),
        },
        expected_volume_stamp: Some(0),
        stamp_token_wrapped: Some(GuardianWrapped {
            enc: enc_t,
            ct: ct_t.try_into().unwrap(),
        }),
    };
    assert_eq!(
        hex(&resp.wrap_aad()),
        v["signed_guardian_response"]["wrap_aad_hex"]
            .as_str()
            .unwrap()
    );
    let resp_body = resp.to_cbor();
    assert_eq!(
        hex(&resp_body),
        v["signed_guardian_response"]["body_cbor_hex"]
            .as_str()
            .unwrap()
    );
    let resp_sig = gk_sk
        .sign(&signing_input(RESP_SIG_DOMAIN, &resp_body))
        .to_bytes();
    assert_eq!(
        hex(&resp_sig),
        v["signed_guardian_response"]["sig_hex"].as_str().unwrap()
    );
    let signed_resp = SignedGuardianEnvelope {
        body: resp_body,
        sig: resp_sig,
    };
    assert_eq!(
        hex(&signed_resp.to_cbor()),
        v["signed_guardian_response"]["signed_cbor_hex"]
            .as_str()
            .unwrap()
    );
    assert!(signed_resp.verify_domain(gk_pk, RESP_SIG_DOMAIN));
    verify_official_denial_and_stamp_vectors(
        v,
        (gk_sk, gk_pk),
        (vm_id, &nonce, guest_pub, &stamp_tok),
    );
}

fn verify_official_denial_and_stamp_vectors(
    v: &serde_json::Value,
    (gk_sk, gk_pk): (&ed25519_dalek::SigningKey, &[u8; 32]),
    (vm_id, nonce, guest_pub, stamp_tok): (&str, &[u8; 32], &[u8; 32], &[u8; 32]),
) {
    use ed25519_dalek::Signer as _;

    let denial = GuardianDenial {
        v: 1,
        vm_id: vm_id.to_owned(),
        nonce: *nonce,
        guest_pub_hash: guest_pub_hash(guest_pub),
        reason: GuardianDenyReason::AwaitingApproval,
    };
    let den_body = denial.to_cbor();
    let den_sig = gk_sk
        .sign(&signing_input(DENY_SIG_DOMAIN, &den_body))
        .to_bytes();
    let signed_den = SignedGuardianEnvelope {
        body: den_body,
        sig: den_sig,
    };
    assert_eq!(
        hex(&signed_den.to_cbor()),
        v["signed_guardian_denial"]["signed_cbor_hex"]
            .as_str()
            .unwrap()
    );

    let confirm = GuardianStampConfirm {
        v: 1,
        vm_id: vm_id.to_owned(),
        target: 1,
        token: *stamp_tok,
    };
    assert_eq!(
        hex(&confirm.to_cbor()),
        v["stamp_confirm_and_ack"]["confirm"]["cbor_hex"]
            .as_str()
            .unwrap()
    );
    let ack = GuardianStampAck {
        v: 1,
        vm_id: vm_id.to_owned(),
        target: 1,
        token_hash: stamp_token_hash(stamp_tok),
    };
    let ack_body = ack.to_cbor();
    let ack_sig = gk_sk
        .sign(&signing_input(STAMP_ACK_SIG_DOMAIN, &ack_body))
        .to_bytes();
    let signed_ack = SignedGuardianEnvelope {
        body: ack_body,
        sig: ack_sig,
    };
    let signed_ack_cbor = signed_ack.to_cbor();
    assert_eq!(
        hex(&signed_ack_cbor),
        v["stamp_confirm_and_ack"]["signed_ack"]["signed_cbor_hex"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        verify_stamp_ack(&signed_ack_cbor, gk_pk, &confirm).unwrap(),
        ack
    );
}

#[test]
fn userdata_sha256_gate_ovmf_url_hint_and_cbor_missing_field_errors_covered() {
    assert!(GuardianNonceRequest::from_cbor(b"\xff").is_err());
    assert!(
        GuardianNonceRequest::from_cbor(&encode_canonical(&Cbor::Map(Vec::new())).unwrap())
            .is_err()
    );
    assert!(split_supplied_vcek_chain(&[0x30, 0x80]).is_err());

    let dir = std::env::temp_dir().join(format!("hippius-seal-ud-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let state_path = crate::seal::state::default_state_path(Some(dir.clone())).unwrap();
    let vault = UnlockedSealVault::from_master_seed([0x51; 32]);
    let pk_hex = vault.guardian_pubkey_hex();
    let amd = SyntheticAmd::new(Product::Genoa);
    exercise_malformed_ovmf_digest_denial(&vault, &state_path, &amd, &pk_hex);

    let ovmf = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
    let ovmf_sha384: [u8; 48] = Sha384::digest(&ovmf).into();
    let (_, guest_pub) = derive_x25519_keypair(b"ud-guest");
    let ud_good = "cc".repeat(32);
    let ud_bad = "dd".repeat(32);
    let cmd = format!(
        "{} hippius.userdata_sha256={ud_good}",
        golden_cmdline("vm-ud", KeyMode::Customer, &pk_hex)
    );
    let meas = launch_digest(&DigestInputs {
        ovmf: &ovmf,
        kernel_sha256: [0x11; 32],
        initrd_sha256: [0x22; 32],
        cmdline: &cmd,
        vcpus: 2,
        vcpu_model: VcpuModel::Genoa,
        guest_features: 1,
    })
    .unwrap();

    let mut cfg =
        GuardianEngineConfig::production(state_path, None, Some(ovmf), Duration::from_secs(1));
    cfg.roots = amd.roots.clone();
    let mut eng = LocalGuardianEngine::new(&vault, cfg);
    eng.apply_pinned_ovmf_url_hint(None, Some("http://insecure/ignored"));
    eng.apply_pinned_ovmf_url_hint(
        Some("9c38f21434bc80e9c5c96043d023d4437a0bbfc2e324b857a280aa16f71e81ae4537f4a020c75b55f5a166043506b1e4"),
        Some("https://mirror.hippius.com/ovmf.fd"),
    );

    eng.set_expected_userdata_sha256(Some(String::new()));
    eng.set_expected_userdata_sha256(Some(ud_bad));
    let n1 = issue_nonce(&mut eng, "vm-ud");
    let rd1 = guardian_report_data(&n1, "vm-ud", &guest_pub, None).unwrap();
    let req1 = GuardianReleaseRequest {
        v: 1,
        vm_id: "vm-ud".to_owned(),
        key_mode: KeyMode::Customer,
        nonce: n1,
        snp_report: amd.sign_report(meas, rd1, 0x3_0000, 0),
        guest_pub,
        vcek_chain: amd.vcek_der.clone(),
        launch_recipe: LaunchRecipe {
            ovmf_sha384,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: cmd,
            vcpus: 2,
            vcpu_type: "EpycGenoa".to_owned(),
            guest_features: 1,
        },
        share_c_version: None,
    };
    assert_eq!(
        eng.handle_request(Some("vm-ud"), GUARDIAN_RELEASE_PATH, &req1.to_cbor())
            .0,
        403
    );

    // Fail-closed: omitting `hippius.userdata_sha256` when `expected_userdata_sha256` is set MUST
    // deny with `Policy`!
    let cmd_no_ud = golden_cmdline("vm-ud", KeyMode::Customer, &pk_hex);
    let n_strip = issue_nonce(&mut eng, "vm-ud");
    let rd_strip = guardian_report_data(&n_strip, "vm-ud", &guest_pub, None).unwrap();
    let mut req_strip = req1.clone();
    req_strip.nonce = n_strip;
    req_strip.launch_recipe.cmdline = cmd_no_ud;
    req_strip.snp_report = amd.sign_report([0xaa; 48], rd_strip, 0x3_0000, 0);
    assert!(matches!(
        eng.handle_request(Some("vm-ud"), GUARDIAN_RELEASE_PATH, &req_strip.to_cbor())
            .2,
        Some(GuardianEvent::Denied {
            reason: GuardianDenyReason::Policy,
            ..
        })
    ));

    eng.set_expected_userdata_sha256(Some(ud_good));
    exercise_expected_boot_artifacts_gate(&mut eng, &amd, meas, guest_pub, req1);
    drop(std::fs::remove_dir_all(&dir));
}

fn exercise_expected_boot_artifacts_gate(
    eng: &mut LocalGuardianEngine<'_>,
    amd: &SyntheticAmd,
    meas: [u8; 48],
    guest_pub: [u8; 32],
    req1: GuardianReleaseRequest,
) {
    let good_art = ExpectedBootArtifacts {
        kernel_sha256: Some("11".repeat(32)),
        initrd_sha256: Some("22".repeat(32)),
        verity_root_hash: Some(ROOT_HEX.to_owned()),
    };
    let wrong_hex = "99".repeat(32);
    for bad_art in [
        ExpectedBootArtifacts {
            kernel_sha256: Some(wrong_hex.clone()),
            ..good_art.clone()
        },
        ExpectedBootArtifacts {
            initrd_sha256: Some(wrong_hex.clone()),
            ..good_art.clone()
        },
        ExpectedBootArtifacts {
            verity_root_hash: Some(wrong_hex),
            ..good_art.clone()
        },
    ] {
        eng.set_expected_boot_artifacts(bad_art);
        let nb = issue_nonce(eng, "vm-ud");
        let rdb = guardian_report_data(&nb, "vm-ud", &guest_pub, None).unwrap();
        let mut rb = req1.clone();
        rb.nonce = nb;
        rb.snp_report = amd.sign_report(meas, rdb, 0x3_0000, 0);
        assert!(matches!(
            eng.handle_request(Some("vm-ud"), GUARDIAN_RELEASE_PATH, &rb.to_cbor())
                .2,
            Some(GuardianEvent::Denied {
                reason: GuardianDenyReason::ReleaseNotPinned,
                ..
            })
        ));
    }

    eng.set_expected_boot_artifacts(good_art);
    let n2 = issue_nonce(eng, "vm-ud");
    let rd2 = guardian_report_data(&n2, "vm-ud", &guest_pub, None).unwrap();
    let mut req2 = req1;
    req2.nonce = n2;
    req2.snp_report = amd.sign_report(meas, rd2, 0x3_0000, 0);
    assert_eq!(
        eng.handle_request(Some("vm-ud"), GUARDIAN_RELEASE_PATH, &req2.to_cbor())
            .0,
        200
    );
}

fn exercise_malformed_ovmf_digest_denial(
    vault: &UnlockedSealVault,
    state_path: &std::path::Path,
    amd: &SyntheticAmd,
    pk_hex: &str,
) {
    let bad_ovmf = vec![0_u8; 4096];
    let bad_ovmf_sha384: [u8; 48] = Sha384::digest(&bad_ovmf).into();
    let mut bad_ovmf_cfg = GuardianEngineConfig::production(
        state_path.to_path_buf(),
        None,
        Some(bad_ovmf),
        Duration::from_secs(1),
    );
    bad_ovmf_cfg.roots = amd.roots.clone();
    let mut eng_bad_ovmf = LocalGuardianEngine::new(vault, bad_ovmf_cfg);
    let (_, gpub0) = derive_x25519_keypair(b"bad-ovmf-guest");
    let n0 = issue_nonce(&mut eng_bad_ovmf, "vm-ud");
    let rd0 = guardian_report_data(&n0, "vm-ud", &gpub0, None).unwrap();
    let req_bad_ovmf = GuardianReleaseRequest {
        v: 1,
        vm_id: "vm-ud".to_owned(),
        key_mode: KeyMode::Customer,
        nonce: n0,
        snp_report: amd.sign_report([0xaa; 48], rd0, 0x3_0000, 0),
        guest_pub: gpub0,
        vcek_chain: amd.vcek_der.clone(),
        launch_recipe: LaunchRecipe {
            ovmf_sha384: bad_ovmf_sha384,
            kernel_sha256: [0x11; 32],
            initrd_sha256: [0x22; 32],
            cmdline: golden_cmdline("vm-ud", KeyMode::Customer, pk_hex),
            vcpus: 2,
            vcpu_type: "EpycGenoa".to_owned(),
            guest_features: 1,
        },
        share_c_version: None,
    };
    assert_eq!(
        eng_bad_ovmf
            .handle_request(
                Some("vm-ud"),
                GUARDIAN_RELEASE_PATH,
                &req_bad_ovmf.to_cbor()
            )
            .0,
        403
    );
}

#[test]
fn ovmf_url_hint_without_a_digest_rewrites_no_pinned_entry() {
    let vault = UnlockedSealVault::from_master_seed([0x52; 32]);
    let cfg = GuardianEngineConfig::production(
        PathBuf::from("unused-seal-state.json"),
        None,
        None,
        Duration::from_secs(1),
    );
    let original: Vec<String> = cfg.pinned_ovmfs.iter().map(|e| e.url.clone()).collect();
    let target = cfg.pinned_ovmfs[1].sha384_hex.clone();
    let mut eng = LocalGuardianEngine::new(&vault, cfg);
    let urls = |eng: &LocalGuardianEngine<'_>| -> Vec<String> {
        eng.cfg.pinned_ovmfs.iter().map(|e| e.url.clone()).collect()
    };

    eng.apply_pinned_ovmf_url_hint(None, Some("https://mirror.example/ovmf.fd"));
    assert_eq!(urls(&eng), original);
    eng.apply_pinned_ovmf_url_hint(Some(&"00".repeat(48)), Some("https://mirror.example/x.fd"));
    assert_eq!(urls(&eng), original);
    eng.apply_pinned_ovmf_url_hint(Some(&target), Some("http://mirror.example/plain.fd"));
    assert_eq!(urls(&eng), original);

    eng.apply_pinned_ovmf_url_hint(Some(&target), Some("https://mirror.example/ovmf.fd"));
    assert_eq!(urls(&eng)[0], original[0]);
    assert_eq!(urls(&eng)[1], "https://mirror.example/ovmf.fd");
}

#[test]
fn release_with_an_unreadable_clock_is_refused_unsigned() {
    let vault = UnlockedSealVault::from_master_seed([0x53; 32]);
    let cfg = GuardianEngineConfig::production(
        PathBuf::from("unused-seal-state.json"),
        None,
        None,
        Duration::from_secs(1),
    );
    let mut eng = LocalGuardianEngine::new(&vault, cfg);
    let nonce = issue_nonce(&mut eng, "vm-clock");
    let (status, body, event) = eng.handle_release_at(Some("vm-clock"), b"not even parsed", None);
    assert_eq!(
        (status, body.as_slice(), event),
        (503, &b"guardian-clock-unavailable"[..], None)
    );
    // The nonce was not spent: the refusal came before any gate.
    assert!(eng.nonces.contains_key(&nonce));
}

/// The guest of `vm-kup`: what its release requests carry besides the kernel.
struct KernelUpgradeGuest<'a> {
    amd: &'a SyntheticAmd,
    ovmf: &'a [u8],
    cmdline: &'a str,
    guest_pub: [u8; 32],
}

/// A boot of `kernel` with its launch digest, as the guest of `vm-kup` sends it.
fn kernel_upgrade_request(
    eng: &mut LocalGuardianEngine<'_>,
    guest: &KernelUpgradeGuest<'_>,
    kernel: [u8; 32],
    share: Option<u32>,
) -> GuardianReleaseRequest {
    let KernelUpgradeGuest {
        amd,
        ovmf,
        cmdline,
        guest_pub,
    } = *guest;
    let meas = launch_digest(&DigestInputs {
        ovmf,
        kernel_sha256: kernel,
        initrd_sha256: [0x22; 32],
        cmdline,
        vcpus: 2,
        vcpu_model: VcpuModel::Genoa,
        guest_features: 1,
    })
    .unwrap();
    let nonce = issue_nonce(eng, "vm-kup");
    let rd = guardian_report_data(&nonce, "vm-kup", &guest_pub, share).unwrap();
    GuardianReleaseRequest {
        v: 1,
        vm_id: "vm-kup".to_owned(),
        key_mode: KeyMode::Customer,
        nonce,
        snp_report: amd.sign_report(meas, rd, 0x3_0000, 0),
        guest_pub,
        vcek_chain: amd.vcek_der.clone(),
        launch_recipe: LaunchRecipe {
            ovmf_sha384: Sha384::digest(ovmf).into(),
            kernel_sha256: kernel,
            initrd_sha256: [0x22; 32],
            cmdline: cmdline.to_owned(),
            vcpus: 2,
            vcpu_type: "EpycGenoa".to_owned(),
            guest_features: 1,
        },
        share_c_version: share,
    }
}

#[test]
fn a_kernel_the_ticket_confirms_is_refused_until_the_customer_approves_it() {
    let dir = std::env::temp_dir().join(format!("hippius-seal-kup-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let state_path = crate::seal::state::default_state_path(Some(dir.clone())).unwrap();
    let vault = UnlockedSealVault::from_master_seed([0x54; 32]);
    let pk_hex = vault.guardian_pubkey_hex();
    let amd = SyntheticAmd::new(Product::Genoa);
    let ovmf = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
    let (guest_sk, guest_pub) = derive_x25519_keypair(b"kup-guest");
    let cmdline = golden_cmdline("vm-kup", KeyMode::Customer, &pk_hex);
    let binding = GuardianBinding::from_cmdline(&cmdline).unwrap().unwrap();
    let mut cfg = GuardianEngineConfig::production(
        state_path.clone(),
        None,
        Some(ovmf.clone()),
        Duration::from_secs(1),
    );
    cfg.roots = amd.roots.clone();
    let mut eng = LocalGuardianEngine::new(&vault, cfg);
    let guest = KernelUpgradeGuest {
        amd: &amd,
        ovmf: &ovmf,
        cmdline: &cmdline,
        guest_pub,
    };
    let send = |eng: &mut LocalGuardianEngine<'_>, kernel: [u8; 32], share: Option<u32>| {
        let req = kernel_upgrade_request(eng, &guest, kernel, share);
        let (status, body, event) =
            eng.handle_request(Some("vm-kup"), GUARDIAN_RELEASE_PATH, &req.to_cbor());
        (status, body, event, req)
    };

    // The first boot pins kernel 0x11 (trust on first use).
    assert_eq!(send(&mut eng, [0x11; 32], None).0, 200);

    // The control plane's ticket names the new kernel; that no longer moves the pin.
    eng.set_expected_boot_artifacts(ExpectedBootArtifacts {
        kernel_sha256: Some("33".repeat(32)),
        initrd_sha256: Some("22".repeat(32)),
        verity_root_hash: Some(ROOT_HEX.to_owned()),
    });
    let (status, body, event, req) = send(&mut eng, [0x33; 32], Some(1));
    assert_eq!(status, 403);
    assert_eq!(
        event,
        Some(GuardianEvent::UpgradeAwaitingApproval {
            vm_id: "vm-kup".to_owned()
        })
    );
    assert!(matches!(
        open_guardian_reply(&body, &binding, &req, &guest_sk).unwrap(),
        OpenedGuardianReply::Denied(GuardianDenyReason::ReleaseNotPinned)
    ));
    let state = SealStateFile::load_or_default(&state_path).unwrap();
    let (pinned, proposed) = state.proposed_upgrade("vm-kup").unwrap();
    assert_eq!(pinned.kernel_sha256, Some("11".repeat(32)));
    assert_eq!(proposed.kernel_sha256, "33".repeat(32));
    assert_eq!(proposed.initrd_sha256, "22".repeat(32));

    // Refused again until approved.
    assert_eq!(send(&mut eng, [0x33; 32], Some(1)).0, 403);

    // Approved locally, the new kernel is released.
    let (kernel, initrd) = ("33".repeat(32), "22".repeat(32));
    let approved = ApprovedBootDigests {
        kernel_sha256: &kernel,
        initrd_sha256: &initrd,
    };
    SealStateFile::transact(&state_path, |st| {
        st.approve_upgrade("vm-kup", approved).map(drop)
    })
    .unwrap();
    assert_eq!(send(&mut eng, [0x33; 32], Some(1)).0, 200);
    drop(std::fs::remove_dir_all(&dir));
}
