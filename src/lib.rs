use std::{
    net::{
        IpAddr, 
        Ipv4Addr,
        SocketAddr
    },
    time::Duration
};
use tokio::{
    self,
    io::AsyncWriteExt
};

mod quinn_interactions;

pub async fn start() {
    let server_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5784);
    let (server_endpoint, server_certificate) = quinn_interactions::create_server_endpoint(server_address).unwrap();

    tokio::spawn(async move {
        // Normally we would use .accept() in something like `while let Some(connection) = server_endpoint.accept().await {}`
        // but since this is a short example, we'll keep it simple
        let incoming_connection = server_endpoint.accept().await.unwrap();
        let connection = incoming_connection.await.unwrap();

        println!("[QUIC Server] -> connection accepted from {}", connection.remote_address());

        // Which ever connection calls open_bi() must write to it's stream first before other stream calls accept_bi()
        while let Ok((mut _send, mut recv)) = connection.accept_bi().await {
            let mut response = Vec::new();

            loop {
                let mut buffer= [0u8; 1];
                match recv.read(&mut buffer).await {
                    Ok(Some(bytes_written_to_buffer)) => {
                        if bytes_written_to_buffer >= 1 {
                            response.push(buffer[0]);
                        }
                    }
                    Ok(None) => {
                        break;
                    }
                    Err(_error) => {
                        break;
                    }
                }
            }
            println!("[QUIC Server] -> String received: {}", String::from_utf8_lossy(&response));

            break;
        }
    });

    let client = quinn_interactions::create_client_endpoint(&[&server_certificate]).unwrap();

    // Connect to server
    let connection = client
        .connect(server_address, "localhost")
        .unwrap()
        .await
        .unwrap();

    println!("[QUIC Client] -> connected to {}", connection.remote_address());

    let (mut send, mut _recv) = connection.open_bi().await.unwrap();
    send.write_all(b"Hello").await.unwrap();
    send.finish().unwrap();
    send.flush().await.unwrap();

    // Wait just a few ms so that the server doesn't drop data on close frame
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Do note that the last side receiving data should actually close the connection
    connection.close(0u32.into(), b"done");

    // Clean shutdown
    client.wait_idle().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn start_main_test() {
        start().await;
    }
}