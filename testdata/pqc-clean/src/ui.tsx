import { RainbowKitProvider } from '@rainbow-me/rainbowkit';
import { lmsClient } from './lms';

export const App = () => <RainbowKitProvider><div>{String(lmsClient)}</div></RainbowKitProvider>;
