const STORAGE_KEY = 'phishing-detector-client-id';

let fallbackId = null;


/**
 * A random ID for this browser, created on the first visit and reused after.
 * The API uses it to keep each visitor's scan history private: no accounts needed.
 */
export function getClientId() {
    try {
        let id = localStorage.getItem(STORAGE_KEY);
        if (!id) {
            id = createId();
            localStorage.setItem(STORAGE_KEY, id);
        }
        return id;
    }
    catch {
        // Storage can be blocked (some private modes). Use an ID for this page
        // visit only: history then lasts until the tab is closed.
        fallbackId ??= createId();
        return fallbackId;
    }
}


/** 32 random bytes as URL-safe text (43 characters): impossible to guess. */
function createId() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    return btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}