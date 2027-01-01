# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Project Governance & Team Roles

- **Project**: [FrostSSH](https://github.com/frostygresh/FrostSSH) (GNU General Public License v3.0)
- **Committers & Reviewers**: Maintainers with write access to the `frostygresh/FrostSSH` repository (`@frostygresh`).
- **Approvers**: Designated SignPath Approvers responsible for reviewing and approving production release signing requests (`@frostygresh`).
- **Account Security**: Multi-Factor Authentication (MFA) is required for all maintainer GitHub and SignPath accounts.

## Build Provenance & Signing Scope

All officially signed FrostSSH binaries are built exclusively from clean commits on **GitHub-hosted runners** (`windows-latest` for x64 and `windows-11-arm` for ARM64) via the public GitHub Actions workflow [`.github/workflows/release-rust-signpath.yml`](.github/workflows/release-rust-signpath.yml).

### Signed Artifacts
- `FrostSSH.exe` (Windows x64 and ARM64 native executables, both standalone inside portable `.zip` archives and embedded inside `.msi` installers)
- `FrostSSH-Rust-v*-win-x64.msi` (Windows x64 WiX MSI installer)
- `FrostSSH-Rust-v*-win-arm64.msi` (Windows ARM64 WiX MSI installer)

### Not Signed
- Local developer builds compiled outside GitHub Actions
- Unverified third-party binaries

## Privacy Policy

FrostSSH is a local desktop SSH client. It does **not** collect telemetry, usage analytics, crash reports, or personal data, and it never transmits credentials or configuration to any cloud service.

- Network connections are made **only** to SSH servers explicitly configured or initiated by the user.
- Saved passwords, SSH private keys, and passphrases are encrypted locally on disk using Windows DPAPI (`DataProtectionScope.CurrentUser`) and never leave the user's machine except during user-initiated SSH authentication.

---

## SignPath Setup Guide (Maintainer Reference)

Once your project application is approved at [signpath.org](https://signpath.org/projects/submit/):

1. **Install the SignPath GitHub App** on `frostygresh/FrostSSH`.
2. **Create a Project** in [app.signpath.io](https://app.signpath.io) with slug `frostssh`.
3. **Create an Artifact Configuration** named `frostssh-release-bundle` (you can also use SignPath's *"Update from an artifact sample"* using the `frostssh-unsigned-release` workflow artifact) with deep-signing for both `.msi` installers and portable `.zip` archives:

   ```xml
   <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1"
                           xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                           xsi:schemaLocation="http://signpath.io/artifact-configuration/v1 https://app.signpath.io/Web/artifact-configuration/v1.xsd">
     <zip-file>
       <msi-file-set>
         <include path="FrostSSH-Rust-v*-win-*.msi" max-matches="2" />
         <for-each>
           <pe-file path="FrostSSH.exe">
             <authenticode-sign />
           </pe-file>
           <authenticode-sign />
         </for-each>
       </msi-file-set>
       <zip-file-set>
         <include path="FrostSSH-Rust-v*-win-*.zip" max-matches="2" />
         <for-each>
           <pe-file path="FrostSSH.exe">
             <authenticode-sign />
           </pe-file>
         </for-each>
       </zip-file-set>
     </zip-file>
   </artifact-configuration>
   ```

4. **Configure Signing Policies** in SignPath:
   - `test-signing`: uses SignPath's Test Signing certificate (auto-approved for CI dry runs).
   - `release-signing`: uses the SignPath Foundation production certificate (triggered on `v*` release tags).
5. **Add GitHub Repository Settings** (*Settings → Secrets and variables → Actions*):
   - **Secret** `SIGNPATH_API_TOKEN`: API token from a SignPath CI submitter user.
   - **Variable** `SIGNPATH_ORGANIZATION_ID`: Your SignPath Organization UUID.
   - *(Optional Variables)* `SIGNPATH_PROJECT_SLUG` (defaults to `frostssh`) and `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` (defaults to `frostssh-release-bundle`).
6. **Cut a Signed Release**:
   - Push a tag (`git tag v1.0.7 && git push origin v1.0.7`) or run **Actions → Release & Sign FrostSSH (Rust)** manually.
