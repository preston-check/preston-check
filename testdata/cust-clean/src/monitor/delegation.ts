const DESIGNATOR = '0xef0100';
// Alert when a treasury address gains code.
export const watch = async (provider: any, addr: string, alert: (m: string) => void) => {
  const code = await provider.getCode(addr);
  if (code.startsWith(DESIGNATOR)) alert('treasury address is delegated');
};
