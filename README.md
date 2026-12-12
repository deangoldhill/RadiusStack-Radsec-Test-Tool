# RadSec Test Tool 3.0.1

Windows amd64 RadSec/RADIUS-over-TLS test client by Dean Goldhill. Free to use under GPL-3.0-only; see `LICENSE` and `source/`.

## Run

Run `RadSec-Test-Tool-3.0.1.exe`. No companion application files are required. Enter the RadSec endpoint, shared secret, trust CA and client certificate/P12 as needed. The indexed **Help** button explains the controls.

## Profiles and attributes

**Profiles → Save local** saves the full test configuration (connection, TLS, embedded certificate material, credentials, request/accounting settings, and Extra attributes). Named profiles appear in the dropdown immediately and persist across app restarts under the same Windows user's `%APPDATA%\RadSecConnectionLab\profiles` directory. Choose a name and click **Load local**. They are not written beside the executable; this works even when the EXE directory is read-only. The older single-slot profile, when present, appears as **Default**.

In **Edit attributes**, **Apply to Extra** or the window's X commits queued rows to Extra; **Cancel** discards them. Save/export then includes Extra attributes. The original certificate *path labels* are not exported: certificate bytes are embedded so the profile can be used after moving the file. Diagnostics filters, search, pause, scroll, and panel visibility are view state, not part of a connection/test profile.

**Export** with the password field blank creates readable `.radsecprofile` JSON containing the full test configuration, including credentials and certificate bytes. Anyone with the file can read those values. A nonblank password optionally creates the older encrypted format; any nonblank length is accepted. **Import** supports both formats (blank password for JSON, matching password for encrypted). Export refuses to overwrite an existing file. A profile still needs valid configured connection/request fields before Save local or Export succeeds.

## Distribution and limits

The EXE runs alone, but redistribution under GPL requires the license and complete corresponding source (or another GPL-compliant source-access method). The GitHub repository must also publish its license and source before being represented as the GPL source. Review third-party dependency notices before public redistribution.

This EXE is unsigned and may show an unknown-publisher/SmartScreen warning; trusted Authenticode signing and timestamping are recommended for distribution. Windows-targeted tests for `identity`, `protocol`, `testprofile`, and the UI package passed under Wine; UI save/list/restart and password-free export/import were smoked under Wine/Xvfb. Native Windows display scaling, SmartScreen, and a real RadSec endpoint were not tested. `go vet -unsafeptr=false ./...` passed; the normal unsafe-pointer vet check is not claimed to pass.
