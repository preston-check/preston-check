package keeper

// Fixture for the P-392 test: a relayer message handler that mints whatever amount the message carries.
func (k Keeper) MintFromMessage(ctx sdk.Context, recipient string, amount sdk.Int) error {
	coins := sdk.NewCoins(sdk.NewCoin("fixture", amount))
	return k.bank.MintCoins(ctx, "wrapped", coins)
}
