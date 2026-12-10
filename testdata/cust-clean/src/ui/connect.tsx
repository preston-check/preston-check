// Browser dApp: asks the user's own wallet to sign. Not a signing service.
export const sign = (provider: any, account: string, msg: string) =>
  provider.request({ method: 'personal_sign', params: [msg, account] });
