// Copy to secrets.h and fill in your own values. secrets.h is git-ignored.
// Must match android/.../Secrets.java. Lower-case hex only.
// Generate: openssl rand -hex 8   (id)   and   openssl rand -hex 32   (key)
#pragma once
#define NET_ID_FIXED   "0000000000000000"
#define NET_KEY_FIXED  "0000000000000000000000000000000000000000000000000000000000000000"
