// Fixture for the P-392 test: a capability proves who may mint, but nothing limits how much.
module fixture::wrapped {
    public entry fun mint_wrapped(admin: &signer, to: address, amount: u64) acquires Caps {
        let caps = borrow_global<Caps>(@fixture);
        coin::mint_with_cap(amount, &caps.mint_cap);
    }
}
