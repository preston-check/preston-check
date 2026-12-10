export async function maybeSign(txId: string, tx: any) {
  const decision = await policyStore.lookup(txId);
  if (decision.approved) {
    return signer.signTransaction(tx);
  }
  return null;
}
