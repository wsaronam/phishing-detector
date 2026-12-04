'''
Settings that differ between computer and the live server.
They come from environment variables, set in Render's dashboard in production.
'''
import os




def _origins(value: str) -> list[str]:
    # "https://a.app, https://b.app/" -> ["https://a.app", "https://b.app"]
    return [origin.strip().rstrip('/') for origin in value.split(',') if origin.strip()]


# Websites allowed to call this API from a browser (comma-separated).
ALLOWED_ORIGINS = _origins(os.getenv('ALLOWED_ORIGINS', 'http://localhost:5173'))

# A header set by the proxy in front of the server with the visitor's real IP,
# which visitors can't fake. On Render: cf-connecting-ip (Cloudflare).
# Leave unset locally: there, anyone could send that header themselves.
CLIENT_IP_HEADER = os.getenv('CLIENT_IP_HEADER', '').strip().lower() or None