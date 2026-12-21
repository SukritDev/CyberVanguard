export async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 45000
): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error('Request timed out after waiting for the server. Please try again.');
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}
