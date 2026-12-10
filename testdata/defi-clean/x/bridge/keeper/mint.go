package keeper

// Fixture for the P-392 test: the handler refuses amounts above the module's mint limit.
func (k Keeper) MintFromMessage(ctx sdk.Context, recipient string, amount sdk.Int) error {
	if amount.GT(k.MintLimit(ctx)) {
		return ErrOverLimit
	}
	coins := sdk.NewCoins(sdk.NewCoin("fixture", amount))
	return k.bank.MintCoins(ctx, "wrapped", coins)
}
