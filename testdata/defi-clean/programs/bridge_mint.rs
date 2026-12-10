// Fixture for the P-392 test: the public path enforces a per-transaction maximum; the private helper is bounded by its callers.
pub fn mint_wrapped(ctx: Context<MintWrapped>, amount: u64) -> Result<()> {
    require!(amount <= MAX_MINT_PER_TX, BridgeError::OverLimit);
    token::mint_to(ctx.accounts.mint_ctx(), amount)?;
    Ok(())
}

fn mint_inner(ctx: Context<MintWrapped>, amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)
}
