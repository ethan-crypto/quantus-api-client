use codec::Encode;
use dilithium_crypto::{pair::crystal_alice, traits::WormholeAddress};
use poseidon_resonance::PoseidonHasher;
use rusty_crystals_hdwallet::wormhole::WormholePair;
use sp_core::{crypto::AccountId32, twox_128, ByteArray, Hasher, H256};
use sp_runtime::traits::IdentifyAccount;
use sp_state_machine::read_proof_check;
use sp_trie::StorageProof;
use substrate_api_client::{
	ac_primitives::{ExtrinsicSigner as GenericExtrinsicSigner, QuantusRuntimeConfig, StorageKey},
	extrinsic::BalancesExtrinsics,
	rpc::JsonrpseeClient,
	Api, GetChainInfo, GetStorage, SubmitAndWatch, XtStatus,
};
use trie_db::{
	node::{Node, NodeHandle},
	NodeCodec, TrieLayout,
};

use serde::Serialize;
use serde_json::json;
use std::{env, fs};

// Define an extrinsic signer type.
type ExtrinsicSigner = GenericExtrinsicSigner<QuantusRuntimeConfig>;

/// JSON bundle we emit
#[derive(Debug, Serialize)]
struct TransferProofBundle {
	transfer_count: u64,
	state_root: String,         // hex (no 0x)
	storage_proof: Vec<String>, // hex-encoded nodes (no 0x)
	indices: Vec<usize>,        // byte offsets in hex-string space, matching your current convention
}

/// Function to compute the leaf hash for the TransferProof storage map key.
/// Parameters:
/// - tx_count: The global transfer count
/// - from: The sender's AccountId.
/// - to: The recipient's AccountId.
/// - amount: The balance amount transferred.
/// Returns: The hashed leaf as a `T::Hash`.
pub fn compute_transfer_proof_leaf(
	tx_count: u64,
	from: &AccountId32,
	to: &AccountId32,
	amount: u128,
) -> [u8; 32] {
	// Step 1: Encode the key components into a single byte vector
	let mut key_bytes = Vec::new();
	key_bytes.extend_from_slice(&tx_count.encode());
	key_bytes.extend_from_slice(&from.encode());
	key_bytes.extend_from_slice(&to.encode());
	key_bytes.extend_from_slice(&amount.encode());
	// Step 2: Hash the concatenated bytes using PoseidonHasher
	PoseidonHasher::hash_storage::<AccountId32>(&key_bytes)
}

// Function to check that the 24 byte suffix of the leaf hash is the last [-32, -8] bytes of the leaf node
pub fn check_leaf(leaf_hash: &[u8; 32], leaf_node: Vec<u8>) -> (bool, usize) {
	let hash_suffix = &leaf_hash[8..32];
	let mut last_idx = 0usize;
	let mut found = false;

	for i in 0..=leaf_node.len().saturating_sub(hash_suffix.len()) {
		if &leaf_node[i..i + hash_suffix.len()] == hash_suffix {
			last_idx = i;
			found = true;
			break;
		}
	}

	log::debug!(
		"Checking leaf hash suffix: {:?} in leaf_node at index: {:?}",
		hex::encode(hash_suffix),
		last_idx
	);
	log::debug!("leaf_node: {:?}", hex::encode(leaf_node.clone()));

	// NOTE: your code used (last_idx * 2) - 16 here to convert to hex-string char offset
	(found, (last_idx * 2).saturating_sub(16))
}

async fn verify_transfer_proof(
	api: &Api<QuantusRuntimeConfig, JsonrpseeClient>,
	from: AccountId32,
	to: AccountId32,
	amount: u128,
	block_hash: H256,
) -> Option<TransferProofBundle> {
	// get block number that contained the transfer proof
	let block = api.get_block(Some(block_hash)).await.ok()??;
	let block_number = block.header.number;
	// Get the block hash of the previous block
	let block_hash_previous = api.get_block_hash(Some(block_number - 1)).await.ok()??;
	// get the transfer count from the previous block
	let transfer_count_previous: u64 = api
		.get_storage("Balances", "TransferCount", Some(block_hash_previous))
		.await
		.ok()?
		.unwrap_or(0u64);
	let transfer_count: u64 = api
		.get_storage("Balances", "TransferCount", Some(block_hash))
		.await
		.ok()?
		.unwrap_or(0u64);

	// Print transfer count range for target block
	log::info!("🍀 Transfer count range: {}..{}", transfer_count_previous, transfer_count);

	let mut correct_storage_key = Vec::<u8>::new();
	let mut correct_leaf_hash = [0u8; 32];
	let mut matched_count: Option<u64> = None;

	let pallet_prefix = twox_128("Balances".as_bytes());
	let storage_prefix = twox_128("TransferProof".as_bytes());
	let storage_key_prefix = [&pallet_prefix[..], &storage_prefix[..]].concat();

	for count in transfer_count_previous..transfer_count {
		let computed_leaf_hash = compute_transfer_proof_leaf(count, &from, &to, amount);
		let storage_key =
			StorageKey([&storage_key_prefix[..], &computed_leaf_hash.as_ref()].concat());
		let storage_value = api
			.get_storage_by_key::<()>(storage_key.clone(), Some(block_hash))
			.await
			.unwrap();
		if storage_value.is_some() {
			correct_storage_key = storage_key.0;
			correct_leaf_hash = computed_leaf_hash;
			matched_count = Some(count);
			log::info!(
                "🍀 Found matching storage key: {:?} for transfer proof with leaf hash: {:?} for transfer count {:?}",
                hex::encode(&correct_storage_key),
                hex::encode(&correct_leaf_hash),
                count
            );
			break;
		}
	}
	if correct_storage_key.is_empty() || correct_leaf_hash == [0u8; 32] {
		log::error!("🍀 No matching storage key / leaf hash found for transfer proof");
		return None;
	}
	let matched_count = matched_count?;

	let storage_key = StorageKey(correct_storage_key.clone());

	let proof = api
		.get_storage_proof_by_keys(vec![storage_key.clone()], Some(block_hash))
		.await
		.ok()??;

	let proof_as_u8: Vec<Vec<u8>> =
		proof.proof.iter().map(|bytes| bytes.as_ref().to_vec()).collect();

	let (leaf_checked, last_idx) =
		check_leaf(&correct_leaf_hash, proof_as_u8[proof_as_u8.len() - 1].clone());
	let check_string = if leaf_checked { "✅" } else { "⚔️" };
	log::info!("🍀 Leaf check: {check_string}");

	for (i, node_data) in proof_as_u8.iter().enumerate() {
		let node_hash = <PoseidonHasher as Hasher>::hash(node_data);
		match <sp_trie::LayoutV1<PoseidonHasher> as TrieLayout>::Codec::decode(node_data) {
			Ok(node) => match &node {
				Node::Empty => log::info!("Proof node {}: Empty", i),
				Node::Leaf(partial, value) => {
					let nibbles: Vec<u8> = partial.right_iter().collect();
					log::info!(
						"Proof node {}: Leaf, partial: {:?}, value: {:?} hash: {:?} bytes: {:?}",
						i,
						hex::encode(&nibbles),
						value,
						node_hash,
						hex::encode(&node_data)
					);
				},
				Node::Extension(partial, _) => {
					let nibbles: Vec<u8> = partial.right_iter().collect();
					log::info!(
						"Proof node {}: Extension, partial: {:?} hash: {:?} bytes: {:?}",
						i,
						hex::encode(&nibbles),
						node_hash,
						hex::encode(&node_data)
					);
				},
				Node::Branch(children, value) => {
					log::info!(
						"Proof node {}: Branch, value: {:?} hash: {:?} bytes: {:?}",
						i,
						value,
						node_hash,
						hex::encode(&node_data)
					);
					for (j, child) in children.iter().enumerate() {
						if let Some(child) = child {
							log::info!("  Child {}: {:?}", j, child);
						}
					}
				},
				Node::NibbledBranch(partial, children, value) => {
					let nibbles: Vec<u8> = partial.right_iter().collect();
					let children = children
						.iter()
						.filter_map(|x| {
							x.as_ref().map(|val| match val {
								NodeHandle::Hash(h) => hex::encode(h),
								NodeHandle::Inline(i) => hex::encode(i),
							})
						})
						.collect::<Vec<String>>();
					log::info!(
                        "Proof node {}: NibbledBranch, partial: {:?}, value: {:?}, children: {:?} hash: {:?} bytes: {:?}",
                        i,
                        hex::encode(&nibbles),
                        value,
                        children,
                        node_hash,
                        hex::encode(&node_data)
                    );
				},
			},
			Err(e) => log::info!("Failed to decode proof node {}: {:?}", i, e),
		}
	}

	let header = api.get_header(Some(block_hash)).await.ok()??;
	let state_root = header.state_root;

	// Build the vectors used in-circuit and capture indices
	let (storage_proof, _ordered_hashes, _parts, indices) =
		prepare_proof_for_circuit(proof_as_u8.clone(), hex::encode(state_root), last_idx);

	// Verify the proof against the runtime (safety)
	let expected_value = ().encode();
	let mut items = Vec::new();
	items.push(correct_storage_key.clone());
	let storage_proof_typed = StorageProof::new(proof_as_u8.clone());
	let result =
		read_proof_check::<PoseidonHasher, &Vec<Vec<u8>>>(state_root, storage_proof_typed, &items);

	match result {
		Ok(map) => match map.get(&correct_storage_key) {
			Some(Some(value)) if value == &expected_value => {
				log::info!("Proof verified for key {:?}", hex::encode(&correct_storage_key));
				Some(TransferProofBundle {
					transfer_count: matched_count,
					state_root: hex::encode(state_root),
					storage_proof,
					indices,
				})
			},
			other => {
				log::error!("Unexpected proof map result: {:?}", other);
				None
			},
		},
		Err(e) => {
			log::error!("Failed to check proof: {:?}", e);
			None
		},
	}
}

fn prepare_proof_for_circuit(
	proof: Vec<Vec<u8>>,
	state_root: String,
	last_idx: usize,
) -> (Vec<String>, Vec<String>, Vec<(String, String)>, Vec<usize>) {
	let mut hashes = Vec::<String>::new();
	let mut bytes = Vec::<String>::new();
	let mut parts = Vec::<(String, String)>::new();
	let mut storage_proof = Vec::<String>::new();
	for node_data in proof.iter() {
		let hash = hex::encode(<PoseidonHasher as Hasher>::hash(node_data));
		let node_bytes = hex::encode(node_data);
		if hash == state_root {
			storage_proof.push(node_bytes);
		} else {
			// don't put the hash in if it is the root
			hashes.push(hash);
			bytes.push(node_bytes.clone());
		}
	}

	log::info!("Finished constructing bytes and hashes vectors {:?} {:?}", bytes, hashes);

	let mut ordered_hashes = Vec::<String>::new();
	let mut indices = Vec::<usize>::new();

	while !hashes.is_empty() {
		for i in (0..hashes.len()).rev() {
			let hash = hashes[i].clone();
			if let Some(last) = storage_proof.last() {
				if let Some(index) = last.find(&hash) {
					let (left, right) = last.split_at(index);
					indices.push(index);
					parts.push((left.to_string(), right.to_string()));
					storage_proof.push(bytes[i].clone());
					ordered_hashes.push(hash.clone());
					hashes.remove(i);
					bytes.remove(i);
				}
			}
		}
	}
	indices.push(last_idx);

	// iterate through the storage proof, printing the size of each.
	for (i, node) in storage_proof.iter().enumerate() {
		println!("Storage proof node {}: {} bytes", i, (node.len() / 16));
	}

	log::info!(
		"Storage proof generated: {:?} {:?} {:?} {:?}",
		&storage_proof,
		parts,
		ordered_hashes,
		indices
	);

	for (i, _) in storage_proof.iter().enumerate() {
		if i == parts.len() {
			break;
		}
		let part = parts[i].clone();
		let hash = ordered_hashes[i].clone();
		if part.1[..64] != hash {
			log::error!("storage proof index incorrect {:?} != {:?}", part.1, hash);
		} else {
			log::info!("storage proof index correct: {:?}", part.0.len());
		}
	}

	(storage_proof, ordered_hashes, parts, indices)
}

#[tokio::main]
#[allow(unused)]
async fn main() {
	env_logger::init();

	// --- simple CLI args: <secret-hex-32-bytes> <amount>
	let args: Vec<String> = env::args().collect();
	if args.len() != 3 {
		eprintln!(
			"Usage: {} <32-byte-hex-secret> <amount>",
			args.get(0).map(String::as_str).unwrap_or("program")
		);
		std::process::exit(1);
	}
	let secret_hex = args[1].trim();
	let amount_to_transfer: u128 = match args[2].parse() {
		Ok(v) => v,
		Err(_) => {
			eprintln!("Amount must be a u128 integer.");
			std::process::exit(1);
		},
	};
	if secret_hex.len() != 64 || !secret_hex.chars().all(|c| c.is_ascii_hexdigit()) {
		eprintln!("Secret must be a 32-byte hex string (64 hex chars, no 0x).");
		std::process::exit(1);
	}
	let secret_encoded: [u8; 32] = hex::decode(secret_hex)
		.unwrap()
		.try_into()
		.unwrap_or_else(|_| panic!("Expected 32 bytes for secret"));

	let client = JsonrpseeClient::with_default_url().await.unwrap();
	let mut api = Api::<QuantusRuntimeConfig, _>::new(client).await.unwrap();

	// Use Alice as signer for the transfer (as in your original code).
	let signer = crystal_alice();
	api.set_signer(ExtrinsicSigner::new(signer));

	let alice: sp_runtime::AccountId32 = crystal_alice().into_account();

	// Build wormhole address from provided secret (unspendable account)
	let wormhole_pair = WormholePair::generate_pair_from_secret(&secret_encoded);
	let wormhole_address = WormholeAddress(wormhole_pair.address);
	let unspendable_account: sp_runtime::AccountId32 = wormhole_address.into_account();
	log::info!("Unspendable account: {:?}", unspendable_account.as_slice());

	// Submit transfer
	let xt = api
		.balance_transfer_allow_death(unspendable_account.clone().into(), amount_to_transfer)
		.await
		.unwrap();
	println!("[+] Transfer extrinsic created: {:?}", xt);
	let report = api.submit_and_watch_extrinsic_until(xt, XtStatus::InBlock).await.unwrap();

	let block_hash = report.block_hash.unwrap();
	println!("[+] Transfer extrinsic got finalized in block {:?}", block_hash);

	// Build & verify proof; emit JSON bundle
	match verify_transfer_proof(
		&api,
		alice.clone(),
		unspendable_account.clone(),
		amount_to_transfer,
		block_hash,
	)
	.await
	{
		Some(bundle) => {
			let json_val = json!({
				"transfer_count": bundle.transfer_count,
				"state_root": bundle.state_root,
				"storage_proof": bundle.storage_proof,
				"indices": bundle.indices,
			});
			let pretty = serde_json::to_string_pretty(&json_val).unwrap();
			println!("{}", pretty);
			let _ = fs::write("transfer_proof.json", &pretty);
			println!("[+] Wrote transfer_proof.json");
		},
		None => {
			eprintln!("Failed to produce verified storage proof JSON.");
			std::process::exit(1);
		},
	}
}
