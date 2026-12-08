// =====================================================
// NEXAGRAPH AI - SHARED AUTHENTICATED API CLIENT
// =====================================================

export const API_BASE_URL =
  import.meta.env.VITE_API_URL ||
  import.meta.env.VITE_API_BASE_URL ||
  "https://nexagraph-api.onrender.com";

const AUTH_TOKEN_KEY = "nexagraph-access-token";

// =====================================================
// AUTHENTICATED FETCH
// =====================================================

export async function authenticatedFetch(
  path: string,
  options: RequestInit = {}
): Promise<Response> {

  const headers = new Headers(options.headers);

  const token = window.localStorage.getItem(AUTH_TOKEN_KEY);

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  try {
    return await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers,
    });
  } catch {
    throw new Error(
      `Cannot reach the NexaGraph API at ${API_BASE_URL}. Check the Render service status, frontend API URL, and FRONTEND_ORIGINS CORS setting.`
    );
  }
}