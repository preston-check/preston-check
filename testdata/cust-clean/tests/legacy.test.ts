export const a = wallet.signAuthorization({ contractAddress, nonce });
export const b = { authorizationList: [a] };
export const c = 'if (a.code.length == 0) {} require(msg.sender == tx.origin)';
export const d = 'random.seed(time.time())';
