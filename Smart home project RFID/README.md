Error codes:
server unreachable / write failed: red+blue flashes
red + two long beeps
clone / forged card: red strobe + rapid beeps
red + one long beep
green + two short beeps


Features:
Rolling counter with HMAC: each card stores a counter plus a 12-byte HMAC-SHA256 tied to its UID. Every granted tap writes a new counter and MAC onto the card.
Clone detection: a copy carries an old counter, so whichever copy is used second is rejected and the card is flagged as cloned. A tamper alert fires, and the card stays blocked until an admin clears it.
Forged or blank cards rejected: a copied UID with no data, or any flipped bit in the data, fails the MAC check and is logged as tampering.
Server-only secret: the master key lives only on the server, and the Pico never holds it.
Re-provisioning invalidates old copies: re-writing a card jumps its counter forward, so every older copy goes stale.
Duplicate UID protection: the server refuses to write a card whose UID already belongs to another record.
Torn-write tolerance: if a card is pulled away mid-write, the previous counter is accepted for 15 seconds, so legitimate users aren’t locked out.
Brute-force lockout: 5 failures in 60 seconds lock the reader or the card’s UID for 120 seconds. Admins can clear lockouts.
Device authentication: every Pico request needs the X-Device-Key header, compared in constant time. Bad keys are logged as tamper events.
Admin protection: login uses a random generated password, constant-time comparison, a limit of 5 login attempts per minute per IP, and HttpOnly SameSite cookies. The secrets file is created with owner-only permissions.
Rules engine: day and hour windows, expiry dates, use limits, and enable/disable per card.
Safe data handling: all SQL is parameterised, counter updates use BEGIN IMMEDIATE transactions so simultaneous taps can’t race, and the dashboard escapes all displayed text.
Complete audit trail: every unlock, denial, expiry, key write, tamper, lockout and admin action is logged live, and an optional door sensor logs forced entry.