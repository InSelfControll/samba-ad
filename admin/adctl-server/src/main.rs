//! adctl-server binary: parse the configuration and serve.

use clap::Parser;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    adctl_server::serve(adctl_server::Config::parse()).await
}
