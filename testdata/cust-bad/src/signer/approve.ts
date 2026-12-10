export async function maybeSign(req: any) {
  if (req.body.riskApproved) {
    return signer.signTransaction(req.body.tx);
  }
  return null;
}
