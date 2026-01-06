const API_BASE = "";

function getAccessToken() {
    return localStorage.getItem("accessToken");
}

function getRefreshToken() {
    return localStorage.getItem("refreshToken");
}

function setTokens(accessToken, refreshToken) {
    localStorage.setItem("accessToken", accessToken);
    localStorage.setItem("refreshToken", refreshToken);
}

function clearTokens() {
    localStorage.removeItem("accessToken");
    localStorage.removeItem("refreshToken");
}

// Wrapper that auto-attaches token and refreshes on 401
async function apiFetch(path, options = {}) {
    const token = getAccessToken();
    const headers = options.headers || {};
    if (token) {
        headers["Authorization"] = "Bearer " + token;
    }
    headers["Content-Type"] = headers["Content-Type"] || "application/json";
    options.headers = headers;

    let response = await fetch(API_BASE + path, options);

    if (response.status === 401 && getRefreshToken()) {
        const refreshed = await tryRefreshToken();
        if (!refreshed) {
            clearTokens();
            window.location.href = "/login.html";
            return response;
        }

        const newToken = getAccessToken();
        headers["Authorization"] = "Bearer " + newToken;
        options.headers = headers;
        response = await fetch(API_BASE + path, options);
    }

    return response;
}

async function tryRefreshToken() {
    const refreshToken = getRefreshToken();
    if (!refreshToken) return false;

    const response = await fetch(API_BASE + "/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken })
    });

    if (!response.ok) return false;

    const data = await response.json();
    setTokens(data.accessToken, data.refreshToken);
    return true;
}
