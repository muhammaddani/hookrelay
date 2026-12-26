// k6 load benchmark for HookRelay event ingestion & idempotent fan-out.
// Run: k6 run -e BASE_URL=http://127.0.0.1:8090 -e ADMIN_TOKEN=$HOOKRELAY_ADMIN_TOKEN benchmarks/k6-load.js
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '15s', target: 25 },
    { duration: '30s', target: 50 },
    { duration: '15s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<150', 'p(99)<300'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://127.0.0.1:8090';
const HEADERS = {
  'Content-Type': 'application/json',
  Authorization: `Bearer ${__ENV.ADMIN_TOKEN}`,
};

export function setup() {
  http.post(
    `${BASE_URL}/api/v1/endpoints`,
    JSON.stringify({
      tenant_id: 'loadtest',
      url: `${BASE_URL}/health`,
      event_types: ['payment.succeeded'],
      max_attempts: 3,
    }),
    { headers: HEADERS },
  );
}

export default function () {
  const idemKey = `k6-${__VU}-${__ITER}`;
  const res = http.post(
    `${BASE_URL}/api/v1/events`,
    JSON.stringify({
      tenant_id: 'loadtest',
      event_type: 'payment.succeeded',
      payload: { vu: __VU, iter: __ITER, amount: 150000 },
    }),
    {
      headers: {
        ...HEADERS,
        'Idempotency-Key': idemKey,
      },
    },
  );
  check(res, {
    'status is 201': (r) => r.status === 201,
  });
  sleep(0.05);
}
