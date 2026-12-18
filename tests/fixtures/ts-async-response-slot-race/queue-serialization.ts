// Negative fixture (round 320): requests are serialized
// through a queue + mutex. The slot is only overwritten
// after the mutex is acquired and the next request is
// shifted off the queue, so the slot never moves while a
// prompt is displayed. The rest of the shape (previous
// rejection, unawaited dispatch, current-slot resolve) is
// deliberately present: serialization alone must silence
// the detector.

interface BridgeRequest {
  id: string;
}

interface BridgeResponse {
  id: string;
  result: { boc: string };
}

type Slot = {
  resolve: (response: BridgeResponse) => void;
  reject: (error: Error) => void;
} | null;

declare const mutex: { acquire: () => Promise<void> };
declare function onTransaction(request: BridgeRequest): Promise<void>;

const responseRef: { current: Slot } = { current: null };
const requestQueue: BridgeRequest[] = [];

export async function processNextRequest(
  request: BridgeRequest,
  resolve: (response: BridgeResponse) => void,
  reject: (error: Error) => void,
): Promise<void> {
  requestQueue.push(request);
  await mutex.acquire();
  const next = requestQueue.shift();
  if (next === undefined) {
    return;
  }
  responseRef.current?.reject(new Error('Request Cancelled'));
  responseRef.current = { resolve, reject };
  onTransaction(next);
}

export function handleClose(response: BridgeResponse): void {
  responseRef.current?.resolve(response);
  responseRef.current = null;
}
