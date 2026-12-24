// Application-level HTTP exchanges have a parsed method. A passively
// recognized HTTP/TLS tunnel may use the same protocol label but is not
// itself a request/response exchange, irrespective of the inbound transport.
export const isHTTPExchange = record =>
  ['http', 'https'].includes(record?.protocol) &&
  Boolean(record?.method) && record.method !== 'CONNECT';

// Encoding is preserved on the wire, so compressed bodies are shown as
// original bytes. A MIME label alone cannot make binary bytes safe text.
export function previewMode(body, data) {
  if (body.encoded) return 'hex';
  const media = body.mediaType || '';
  const json = media === 'application/json' || media.endsWith('+json');
  const text = !media || json || media.startsWith('text/') ||
    media.endsWith('+xml') || ['application/xml', 'application/javascript',
      'application/x-www-form-urlencoded'].includes(media);
  if (!text || !data) return text ? (json ? 'json' : 'text') : 'hex';
  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(data);
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decoded)) return 'hex';
  } catch {
    return 'hex';
  }
  return json ? 'json' : 'text';
}
