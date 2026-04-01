use std::{
    io::Error as IoError,
    net::{
        IpAddr,
        Ipv4Addr,
        SocketAddr
    },
    sync::Arc
};
use rcgen::{
    self,
    Error as RCGenError
};
use quinn::{
    ClientConfig,
    ServerConfig,
    Endpoint
};
pub use rustls::{
    pki_types::{
        CertificateDer,
        PrivatePkcs8KeyDer
    },
    Error as RustlsError
};
use thiserror::Error as ThisErrorError;

// Custom error
#[derive(ThisErrorError, Debug)]
pub enum CustomError {
    #[error("rcgen error: {0}")]
    RCGenError(#[from] RCGenError),

    #[error("rustls error: {0}")]
    RustLsError(#[from] RustlsError),

    #[error("stdio error: {0}")]
    IoError(#[from] IoError),

    #[error("Miscellaneous error: {0}")]
    MiscellaneousError(String)
}

// Use Box errors by default
//type Result<T> = result::Result<T, Box<dyn stderror::Error>>;

/// Static lifetime so that the certificateDer is needed for the whole time that ServerConfig is still around
fn create_default_server_config() -> Result<(ServerConfig, CertificateDer<'static>), CustomError> {
    // Generate self signed certificate valid for domain name: localhost
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;

    // Encode certificate using Distinguished Encoding Rules (DER)
    let certificate_der = CertificateDer::from(certificate.cert);

    // PKCS 8 is standard format for private key information storage
    // Pcks8KeyDer is private key in PCKS 8 format encoded using DER
    let cert_private_key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());

    // ServerConfig is what governs incoming connections
    let server_configuration = ServerConfig::with_single_cert(vec![certificate_der.clone()], cert_private_key.into())?;
    
    // consider transport config here using server_config.transport (https://github.com/quinn-rs/quinn/blob/main/quinn/examples/common/mod.rs)

    Ok((server_configuration, certificate_der))
}

/// Build default quinn client config
/// Trust server certificates
/// ## Arguments
/// - trusted_server_certificates: List of trusted DER formted server certificates
fn create_default_client_config(trusted_server_certificates: &[&[u8]]) -> Result<ClientConfig, CustomError> {
    // Create the container for the trusted certificates
    let mut trusted_certificates = rustls::RootCertStore::empty();

    for trusted_server_certificate in trusted_server_certificates {
        // Interpret the u8 array slice as a CertificateDer by
        // dereferencing (following the pointer to the data it points to) the 2nd reference
        // However, this is a double reference and only need to * since CertDer..::from() will auto * once
        trusted_certificates.add(CertificateDer::from(*trusted_server_certificate))?;
    }

    // Create ClientConfig using the trusted certs using Arc for shared referencing, and mapping the error to our custom error
    Ok(ClientConfig::with_root_certificates(Arc::new(trusted_certificates)).map_err(|e| CustomError::MiscellaneousError(e.to_string()))?)
}

/// Create a QUIC server endpoint
/// ## Arguments
/// - bind_address: Address to listen to for incoming connections
pub fn create_server_endpoint(bind_address: SocketAddr) -> Result<(Endpoint, CertificateDer<'static>), CustomError> {
    let (server_configuration, server_certificate) = create_default_server_config()?;

    // Create the QUIC endpoint
    let server_endpoint = Endpoint::server(server_configuration, bind_address)?;

    Ok((server_endpoint, server_certificate))
}

/// Create a QUIC endpoint
pub fn create_client_endpoint(trusted_server_certificates: &[&[u8]]) -> Result<Endpoint, CustomError> {
    let client_configuration = create_default_client_config(trusted_server_certificates)?;

    // Create a client endpoint
    // Uses 0.0.0.0:0 because the client does not need fixed address
    // The client is the one picking up the phone, dialing the server, and the server picks up the ringing phone
    let mut endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    endpoint.set_default_client_config(client_configuration);

    Ok(endpoint)
}