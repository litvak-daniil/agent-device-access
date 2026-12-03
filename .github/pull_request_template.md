**What changes and why** (one concern; link the issue)

**Tests**: the test that fails without this change; which tests outside CI you ran (`supabase test db`,
`supabase/tests/hub_live.py`, a `tests/flow` marker, the device smoke), or why none.

**Contract**: does the wire, a hub table or the state on disk change? If so, the `CONTRACT.md` text, and whether a
device installed from an older build keeps working.
