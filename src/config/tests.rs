use super::*;

#[test]
fn server_config_defaults_and_accessors() {
    let cfg: ServerConfig = toml::from_str(
        r#"
        bindPort = 7000
        [auth]
        method = "token"
        token = "secret"
        [transport]
        ws = true
        "#,
    )
    .unwrap();

    assert_eq!(cfg.bind_addr, "0.0.0.0");
    assert_eq!(cfg.bind_port, 7000);
    assert!(cfg.ws_enabled());
    assert_eq!(cfg.auth_token().as_deref(), Some("secret"));
    assert!(cfg.tls_config().is_none());
}

#[test]
fn client_config_defaults_and_accessors() {
    let cfg: ClientConfig = toml::from_str(
        r#"
        serverAddr = "example.com"
        serverPort = 443
        [transport]
        proxyURL = ""
        [transport.tls]
        enable = true
        [[proxies]]
        name = "ssh"
        localPort = 22
        remotePort = 6000
        "#,
    )
    .unwrap();

    assert!(cfg.tls_enabled());
    assert_eq!(cfg.ws_path(), "/");
    assert_eq!(cfg.proxy_url(), None);
    assert_eq!(cfg.auth_token(), None);
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Tcp);
    assert_eq!(cfg.proxies[0].local_ip, "127.0.0.1");
}

#[test]
fn proxy_type_parses_tcp_and_unknown() {
    let cfg: ClientConfig = toml::from_str(
        r#"
        serverAddr = "example.com"
        serverPort = 443
        [[proxies]]
        name = "tcp-ok"
        type = "tcp"
        localPort = 22
        remotePort = 6000
        [[proxies]]
        name = "udp-skip"
        type = "udp"
        localPort = 53
        remotePort = 6053
        "#,
    )
    .unwrap();

    assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Tcp);
    assert_eq!(cfg.proxies[1].proxy_type, ProxyType::Unsupported);
}
