// A plain HTTP Authorization header is not an EIP-7702 authorization.
export const bearer = (req: any) => req.headers.authorization;
