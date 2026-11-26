/// <reference types="vite/client" />
import type { DshDeckPreloadApi } from '../shared/ipc';

declare global {
  interface Window {
    dshDeck?: DshDeckPreloadApi;
  }
}

export {};
