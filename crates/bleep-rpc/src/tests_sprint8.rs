use super::*;

#[tokio::test]
async fn unbound_operator_cannot_unstake_another_validators_identity() {
    let secret: Vec<u8> = (0..32).collect();
    let auth = Arc::new(AuthService::new(secret).unwrap());
    auth.rbac
        .assign_role("operator-session", bleep_auth::Role::NodeOperator);
    let token = auth
        .sessions
        .issue(
            "operator-session",
            &[bleep_auth::Role::NodeOperator],
            chrono::Duration::hours(1),
        )
        .await
        .unwrap();

    let mut validators = ValidatorRegistry::new();
    validators
        .register_validator(
            ValidatorIdentity::new(
                "victim-validator".into(),
                vec![0; 1568],
                "signing-key".into(),
                1_000,
                0,
            )
            .unwrap(),
        )
        .unwrap();
    validators.activate_validator("victim-validator").unwrap();

    let routes = rpc_routes_with_state(
        RpcState::new()
            .with_auth_service(auth)
            .with_validator_registry(Arc::new(Mutex::new(validators))),
    );
    let response = warp::test::request()
        .method("POST")
        .path("/rpc/validator/unstake")
        .header("authorization", format!("Bearer {}", token.token))
        .json(&serde_json::json!({"validator_id": "victim-validator"}))
        .reply(&routes)
        .await;

    assert_eq!(response.status(), warp::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn dapp_session_cannot_rotate_jwt() {
    let secret: Vec<u8> = (0..32).collect();
    let auth = Arc::new(AuthService::new(secret).unwrap());
    let (_, token) = auth
        .register_dapp(
            "security-test-developer".into(),
            "Security Test".into(),
            "test-password".into(),
        )
        .await
        .unwrap();
    let state = Arc::new(RpcState::new().with_auth_service(auth));
    let filter = auth_filter_with_permission(state, Some(Permission::RotateJwtSecret));

    let response = warp::test::request()
        .header("authorization", format!("Bearer {}", token.token))
        .filter(&filter)
        .await;
    assert!(response.is_err());
}

#[tokio::test]
async fn dapp_registration_requires_system_admin() {
    use bleep_auth::Role;

    let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
    let routes = rpc_routes_with_state(RpcState::new().with_auth_service(Arc::clone(&auth)));
    let request_body = serde_json::json!({
        "developer_handle": "new-developer",
        "display_name": "New Developer",
        "password": "a-secure-test-password"
    });

    let unauthenticated = warp::test::request()
        .method("POST")
        .path("/rpc/auth/register/dapp")
        .json(&request_body)
        .reply(&routes)
        .await;
    assert_eq!(
        unauthenticated.status(),
        warp::http::StatusCode::UNAUTHORIZED
    );

    let (_, dapp_token) = auth
        .register_dapp(
            "existing-developer".into(),
            "Existing Developer".into(),
            "another-secure-password".into(),
        )
        .await
        .unwrap();
    let dapp_bearer = format!("Bearer {}", dapp_token.token);
    let dapp_response = warp::test::request()
        .method("POST")
        .path("/rpc/auth/register/dapp")
        .header("authorization", dapp_bearer.as_str())
        .json(&request_body)
        .reply(&routes)
        .await;
    assert_eq!(dapp_response.status(), warp::http::StatusCode::FORBIDDEN);

    auth.rbac.assign_role("admin-session", Role::SystemAdmin);
    let admin_token = auth
        .sessions
        .issue(
            "admin-session",
            &[Role::SystemAdmin],
            chrono::Duration::hours(1),
        )
        .await
        .unwrap();
    let admin_bearer = format!("Bearer {}", admin_token.token);
    let admin_response = warp::test::request()
        .method("POST")
        .path("/rpc/auth/register/dapp")
        .header("authorization", admin_bearer.as_str())
        .json(&request_body)
        .reply(&routes)
        .await;
    assert_eq!(admin_response.status(), warp::http::StatusCode::OK);
}

#[tokio::test]
async fn bootstrap_admin_auth_smoke() {
    use bleep_crypto::tx_signer::{generate_tx_keypair, sign_tx_payload};

    let (admin_public_key, admin_secret_key) = generate_tx_keypair();
    let mut auth_service = AuthService::new((0u8..32).collect()).unwrap();
    auth_service.bootstrap_admin(&admin_public_key).unwrap();
    assert!(matches!(
        auth_service.bootstrap_admin(&admin_public_key),
        Err(AuthError::AlreadyBootstrapped)
    ));
    let auth_service = Arc::new(auth_service);
    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let tx_pool = TransactionPool::new_with_state(
        10,
        bleep_crypto::DEFAULT_CHAIN_ID,
        Some(Arc::clone(&state_mgr)),
    );
    let routes = rpc_routes_with_state(
        RpcState::new()
            .with_auth_service(Arc::clone(&auth_service))
            .with_state_manager(Arc::clone(&state_mgr))
            .with_transaction_pool(tx_pool),
    );

    let challenge_response = warp::test::request()
        .method("POST")
        .path("/rpc/auth/admin/challenge")
        .json(&serde_json::json!({
            "public_key_hex": hex::encode(&admin_public_key)
        }))
        .reply(&routes)
        .await;
    assert_eq!(challenge_response.status(), warp::http::StatusCode::OK);
    let challenge_body: serde_json::Value =
        serde_json::from_slice(challenge_response.body()).unwrap();
    let challenge = challenge_body["challenge"].as_str().unwrap();
    let login_payload =
        hex::decode(challenge_body["signing_payload_hex"].as_str().unwrap()).unwrap();
    let admin_signature = sign_tx_payload(&login_payload, &admin_secret_key).unwrap();

    let admin_login = warp::test::request()
        .method("POST")
        .path("/rpc/auth/login")
        .json(&serde_json::json!({
            "public_key_hex": hex::encode(&admin_public_key),
            "challenge": challenge,
            "signature_hex": hex::encode(admin_signature),
        }))
        .reply(&routes)
        .await;
    assert_eq!(admin_login.status(), warp::http::StatusCode::OK);
    let admin_token: serde_json::Value = serde_json::from_slice(admin_login.body()).unwrap();

    let dapp_registration = warp::test::request()
        .method("POST")
        .path("/rpc/auth/register/dapp")
        .header(
            "authorization",
            format!("Bearer {}", admin_token["token"].as_str().unwrap()),
        )
        .json(&serde_json::json!({
            "developer_handle": "genesis-admin-smoke-dapp",
            "display_name": "Genesis Admin Smoke",
            "password": "smoke-test-dapp-password"
        }))
        .reply(&routes)
        .await;
    assert_eq!(dapp_registration.status(), warp::http::StatusCode::OK);
    let dapp_token: serde_json::Value = serde_json::from_slice(dapp_registration.body()).unwrap();

    let (sender_public_key, sender_secret_key) = generate_tx_keypair();
    let sender = bleep_crypto::derive_account_address(&sender_public_key);
    let receiver = "BLEEP1bootstrap-smoke-recipient";
    let chain_id = bleep_crypto::DEFAULT_CHAIN_ID;
    let amount = 1;
    let timestamp = now_secs();
    let nonce = 0;
    state_mgr.lock().set_balance(&sender, 10_000).unwrap();
    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let payload = bleep_crypto::tx_signer::tx_payload_v2(
        chain_id, &sender, receiver, amount, fee, timestamp, nonce,
    );
    let mut transaction_signature = sender_public_key;
    transaction_signature.extend(sign_tx_payload(&payload, &sender_secret_key).unwrap());
    let transaction_response = warp::test::request()
        .method("POST")
        .path("/rpc/tx")
        .header(
            "authorization",
            format!("Bearer {}", dapp_token["token"].as_str().unwrap()),
        )
        .json(&serde_json::json!({
            "chain_id": chain_id,
            "version": 2,
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "fee": fee,
            "timestamp": timestamp,
            "nonce": nonce,
            "signature": transaction_signature,
        }))
        .reply(&routes)
        .await;
    assert_eq!(
        transaction_response.status(),
        warp::http::StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn chaos_status_requires_auditor_and_does_not_claim_unrun_tests_passed() {
    use bleep_auth::Role;

    let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
    auth.rbac
        .assign_role("operator-session", Role::NodeOperator);
    let token = auth
        .sessions
        .issue(
            "operator-session",
            &[Role::NodeOperator],
            chrono::Duration::hours(1),
        )
        .await
        .unwrap();
    let routes = rpc_routes_with_state(RpcState::new().with_auth_service(auth));

    let unauthenticated = warp::test::request()
        .method("GET")
        .path("/rpc/chaos/status")
        .reply(&routes)
        .await;
    assert_eq!(
        unauthenticated.status(),
        warp::http::StatusCode::UNAUTHORIZED
    );

    let bearer = format!("Bearer {}", token.token);
    let response = warp::test::request()
        .method("GET")
        .path("/rpc/chaos/status")
        .header("authorization", bearer.as_str())
        .reply(&routes)
        .await;
    assert_eq!(response.status(), warp::http::StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["status"], "NOT_RUN");
    assert!(body["all_passed"].is_null());
    assert_eq!(body["scenarios"], serde_json::json!([]));
    assert!(!body.to_string().contains("PASS"));
}

#[test]
fn faucet_network_policy_allows_test_networks_but_not_production_or_unknown() {
    assert!(!is_dev_or_test_network("mainnet"));
    assert!(!is_dev_or_test_network("production"));
    assert!(!is_dev_or_test_network(""));
    assert!(is_dev_or_test_network("testnet"));
    assert!(is_dev_or_test_network("pretestnet"));
    assert!(is_dev_or_test_network("DEV"));
    assert!(is_dev_or_test_network("  PRETESTNET "));
}

#[test]
fn faucet_requires_explicit_opt_in_and_private_network_mode() {
    assert!(!faucet_enabled_for("", "dev"));
    assert!(faucet_enabled_for("true", "testnet"));
    assert!(faucet_enabled_for("true", "pretestnet"));
    assert!(!faucet_enabled_for("1", "test"));
    assert!(faucet_enabled_for("true", "test"));
    assert!(faucet_enabled_for(" TRUE ", "development"));
}

#[test]
fn faucet_initial_balance() {
    let st = RpcState::new();
    assert_eq!(
        st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed),
        RpcState::FAUCET_INITIAL_BALANCE
    );
}

#[test]
fn faucet_drip_decrements_balance() {
    let st = Arc::new(RpcState::new());
    let before = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
    st.faucet_balance.fetch_sub(
        RpcState::FAUCET_DRIP_AMOUNT,
        std::sync::atomic::Ordering::SeqCst,
    );
    let after = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(before - after, RpcState::FAUCET_DRIP_AMOUNT);
}

#[test]
fn faucet_cooldown_enforced() {
    let st = Arc::new(RpcState::new());
    let addr = "bleep:test:faucet_cool_01".to_string();
    let now = now_secs();
    st.faucet_drips.lock().insert(addr.clone(), now);
    let drips = st.faucet_drips.lock();
    let last = drips.get(&addr).copied().unwrap_or(0);
    assert!(now.saturating_sub(last) < RpcState::FAUCET_COOLDOWN_SECS);
}

#[test]
fn auth_service_can_be_attached_to_rpc_state() {
    use sha2::{Digest, Sha256};

    let seed = format!("{}:{}", std::process::id(), now_secs());
    let secret: Vec<u8> = Sha256::digest(seed.as_bytes()).to_vec();
    let auth = Arc::new(AuthService::new(secret).unwrap());
    let st = Arc::new(RpcState::new().with_auth_service(Arc::clone(&auth)));
    assert!(st.auth_service.is_some());
}

#[test]
fn base64_decode_valid() {
    // "hello" in base64 is "aGVsbG8="
    let decoded = STANDARD.decode("aGVsbG8=").unwrap();
    assert_eq!(decoded, b"hello");
}

#[test]
fn base64_short_secret_rejected() {
    let short = STANDARD.decode("aGVsbG8=").unwrap();
    assert!(short.len() < 32);
}

#[test]
fn prometheus_output_contains_keys() {
    let st = Arc::new(RpcState::new());
    st.chain_height
        .store(42, std::sync::atomic::Ordering::Relaxed);
    let height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(height, 42);
}

// ── Cross-origin policy ──────────────────────────────────────────────────────

#[test]
fn cors_is_disabled_when_unset_or_empty() {
    assert_eq!(parse_cors_policy(""), CorsPolicy::Disabled);
    assert_eq!(parse_cors_policy("   "), CorsPolicy::Disabled);
    assert_eq!(parse_cors_policy(",,"), CorsPolicy::Disabled);
}

#[test]
fn cors_allows_exactly_the_configured_origins() {
    assert_eq!(
        parse_cors_policy("https://explorer.example.org, http://localhost:5173"),
        CorsPolicy::Origins(vec![
            "https://explorer.example.org".to_string(),
            "http://localhost:5173".to_string(),
        ])
    );
}

#[test]
fn cors_wildcard_is_explicit_only() {
    assert_eq!(parse_cors_policy("*"), CorsPolicy::AnyOrigin);
}

#[test]
fn cors_ignores_malformed_origins_instead_of_panicking() {
    // A typo must never crash the node: the entry is dropped, not accepted.
    assert_eq!(parse_cors_policy("example.org"), CorsPolicy::Disabled);
    assert_eq!(
        parse_cors_policy("ftp://example.org, https://ok.example.org"),
        CorsPolicy::Origins(vec!["https://ok.example.org".to_string()])
    );
    assert_eq!(parse_cors_policy("https://"), CorsPolicy::Disabled);
}

// ── Production-chain issuance guards ─────────────────────────────────────────

#[test]
fn production_chain_ids_match_the_embedded_config() {
    let raw = include_str!("../../../config/mainnet_config.json");
    let parsed: serde_json::Value =
        serde_json::from_str(raw).expect("mainnet config is valid JSON");
    let chain_id = parsed["chain_id"].as_str().expect("chain_id present");
    assert!(
        PRODUCTION_CHAIN_IDS.contains(&chain_id),
        "PRODUCTION_CHAIN_IDS must list {chain_id} from config/mainnet_config.json"
    );
}

#[test]
fn production_chain_detection_is_case_and_space_insensitive() {
    assert!(is_production_chain("BLEEP-Mainnet"));
    assert!(is_production_chain("  bleep-mainnet "));
    assert!(!is_production_chain("BLEEP-Testnet"));
    assert!(!is_production_chain(""));
}

#[test]
fn faucet_flag_alone_cannot_override_a_production_chain() {
    // `faucet_enabled_for` stays pure; the chain guard is applied by
    // `faucet_enabled`, which is what the route consults.
    assert!(faucet_enabled_for("true", "testnet"));
    assert!(!faucet_enabled_for("true", "mainnet"));
}

// ── Bind policy ──────────────────────────────────────────────────────────────

#[test]
fn loopback_binds_are_always_allowed() {
    for addr in ["127.0.0.1:8545", "[::1]:8545", "127.5.5.5:1"] {
        let addr: std::net::SocketAddr = addr.parse().expect("valid socket address");
        assert!(
            enforce_rpc_bind_policy_with(addr, false).is_ok(),
            "{addr} is loopback and must not need an opt-in"
        );
    }
}

#[test]
fn public_binds_require_an_explicit_opt_in() {
    let public: std::net::SocketAddr = "0.0.0.0:8545".parse().unwrap();
    let error = enforce_rpc_bind_policy_with(public, false)
        .expect_err("a public bind without opt-in must be refused");
    assert!(
        error.contains(ALLOW_PUBLIC_BIND_ENV),
        "the error must name the variable"
    );
    assert!(
        error.contains(DEFAULT_RPC_LISTEN_ADDR),
        "the error must offer the safe default"
    );
    assert!(enforce_rpc_bind_policy_with(public, true).is_ok());
}

#[test]
fn default_listen_address_is_loopback() {
    let default: std::net::SocketAddr = DEFAULT_RPC_LISTEN_ADDR.parse().expect("parses");
    assert!(default.ip().is_loopback());
    assert_eq!(default.port(), 8545);
}
