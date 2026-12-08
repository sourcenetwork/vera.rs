use serde_json::json;
use vera_modules::vera::abi::IVera;

use super::fixture::{Certified, key, minimum, record};
use super::*;
use crate::client::stub::{Reply, Stub};

#[tokio::test]
async fn the_list_is_read_with_the_term_of_the_block_it_was_read_at() {
    let state = Certified::new(vec![record(1, 0, None), record(2, 4, Some(9))]);
    let stub = Stub::serve(vec![state.devices(12, 3)]);
    let client = VeraClient::new(stub.url.clone());
    let list = client.read_devices(10, &state.key()).await.unwrap();

    assert_eq!((list.revision, list.term), (12, 3));
    assert_eq!(list.devices.entries().len(), 2);
    assert_eq!(list.devices.listed().collect::<Vec<_>>(), [key(1).0]);
    let removed = list.devices.get(&key(2).0).unwrap();
    assert_eq!((removed.admitted, removed.removed), (4, Some(9)));
    assert!(matches!(
        list.term_devices(),
        TermDevices::Listed { term: 3, .. }
    ));

    let requests = stub.requests();
    assert_eq!(requests[0]["method"], "vera_getCurrentPrefixProof");
    assert_eq!(
        requests[0]["params"][1],
        format!("0x{}", hex::encode(DEVICE_RECORDS_PREFIX))
    );
    assert_eq!(minimum(&requests[0]), 10);
}

#[tokio::test]
async fn an_empty_list_is_certified_as_empty() {
    let state = Certified::new(vec![]);
    let stub = Stub::serve(vec![state.devices(5, 0)]);
    let client = VeraClient::new(stub.url.clone());
    let list = client.read_devices(0, &state.key()).await.unwrap();
    assert!(list.devices.entries().is_empty());
}

#[tokio::test]
async fn a_list_below_the_minimum_revision_is_refused() {
    let state = Certified::new(vec![record(1, 0, None)]);
    let stub = Stub::serve(vec![state.devices(12, 0)]);
    let client = VeraClient::new(stub.url.clone());
    assert!(matches!(
        client.read_devices(13, &state.key()).await,
        Err(ClientError::Permission(_))
    ));
}

#[tokio::test]
async fn a_list_certified_under_another_key_is_refused() {
    let state = Certified::new(vec![record(1, 0, None)]);
    let stub = Stub::serve(vec![state.devices(12, 0)]);
    let client = VeraClient::new(stub.url.clone());
    let other = vera_domain::testing::TestDeployment::new(8).key();
    assert!(client.read_devices(0, &other).await.is_err());
}

#[tokio::test]
async fn a_record_that_is_not_a_device_record_is_refused() {
    let (device, value) = record(1, 0, None);
    let short_key = [DEVICE_PREFIX, b"short"].concat();
    let removed_before_admitted = record(2, 9, Some(4));
    for malformed in [
        (short_key, value),
        (device, b"not a record".to_vec()),
        removed_before_admitted,
    ] {
        let state = Certified::new(vec![record(3, 0, None), malformed]);
        let stub = Stub::serve(vec![state.devices(12, 0)]);
        let client = VeraClient::new(stub.url.clone());
        assert!(matches!(
            client.read_devices(0, &state.key()).await,
            Err(ClientError::InvalidResponse("invalid device record"))
        ));
    }
}

#[tokio::test]
async fn the_unauthenticated_query_decodes_the_list_and_refuses_a_malformed_one() {
    let entry = |device: u8| json!({"device": key(device), "admission": 0, "admitted": 0});
    let reply = |entries: serde_json::Value| {
        let output =
            IVera::getDevicesCall::abi_encode_returns(&entries.to_string().into_bytes().into());
        Reply::Result(json!({
            "output": format!("0x{}", hex::encode(output)),
            "blockNumber": "0x5",
            "timestamp": "0x6",
        }))
    };
    let mut ordered = [entry(1), entry(2)];
    ordered.sort_by_key(|entry| entry["device"].as_str().unwrap().to_owned());
    let [first, second] = ordered;
    let stub = Stub::serve(vec![
        reply(json!([first, second])),
        reply(json!([second, first])),
    ]);
    let client = VeraClient::new(stub.url.clone());
    let devices = client.devices().await.unwrap();
    assert_eq!(devices.entries().len(), 2);
    assert!(matches!(client.devices().await, Err(ClientError::Json(_))));

    let requests = stub.requests();
    assert_eq!(requests[0]["method"], "vera_call");
    assert_eq!(
        requests[0]["params"][1],
        format!("0x{}", hex::encode(IVera::getDevicesCall {}.abi_encode()))
    );
}
