import http from 'k6/http';
import { check } from 'k6';

export const options = {
  vus: 50,
  duration: '30s',
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<25', 'p(99)<50'],
  },
};

const TARGET = __ENV.CHAMBER_URL || 'http://localhost:8080/mcp';

export default function () {
  const payload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/list',
  });

  const params = {
    headers: {
      'Content-Type': 'application/json',
      'Origin': 'http://localhost:3000',
      'Mcp-Method': 'tools/list',
      'X-Load-Test': 'true',
    },
  };

  const res = http.post(TARGET, payload, params);
  check(res, {
    'status is 200': (r) => r.status === 200,
  });
}
