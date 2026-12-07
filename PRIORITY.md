# Fix priority

1. **Rotate and remove the updater key** (MC-2026-01). This is the only finding
   that lets an outsider produce something the application itself trusts. Do it
   before anything else, and treat the current key as burned: it is in public
   history and in every clone.
2. **Require authentication when HTTP exposure is enabled** (MC-2026-02). A
   network listener that inherits the desktop `skipAuth` default turns every
   configured filesystem/shell tool into an unauthenticated remote capability.
3. **Forced credential change or random admin password** (MC-2026-03).
4. **Investigate the fresh-install migration abort** seen with v26.11.25 on
   Linux; even if environment-specific, a first-run crash before the UI is a
   reliability problem.
