// Fixture for the P-392 test: the capability proves who may mint and the function limits how much.
module fixture::wrapped {
    public entry fun mint_wrapped(admin: &signer, to: address, amount: u64) acquires Caps {
        assert!(amount <= MAX_MINT, E_OVER_LIMIT);
        let caps = borrow_global<Caps>(@fixture);
        coin::mint_with_cap(amount, &caps.mint_cap);
    }
}
