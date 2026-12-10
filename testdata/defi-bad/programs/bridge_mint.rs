// Fixture for the P-392 test: a program that mints whatever amount the relayed message carries.
pub fn mint_wrapped(ctx: Context<MintWrapped>, amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?;
    Ok(())
}
