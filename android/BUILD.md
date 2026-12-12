# Link Checker — Android App

This folder contains the Android source for the Link Checker app. The app is a
single screen with a WebView that loads the same web tool files
(`index.html`, `style.css`, `app.js`) from the app assets, so the tool works
fully offline on the phone. Web links and WhatsApp share links open in the
user's own browser or WhatsApp app instead of inside the WebView.

- Package: `com.abdulhanan.linkchecker`
- Version: 1.0 (versionCode 1)
- Minimum Android: 7.0 (API 24), target API 34
- Permissions: none. The tool itself needs no internet.

## How the APK was built

The APK was built manually with the Android SDK command-line tools
(platform android-34, build-tools 34.0.0) and JDK 17. No Gradle was used.

1. Copy `index.html`, `style.css` and `app.js` from the project root into a
   build `assets/` folder.
2. Compile resources: `aapt2 compile --dir android/res -o res.zip`
3. Link the APK: `aapt2 link` with the AndroidManifest, the assets folder
   and `android.jar`, setting version code/name and SDK levels.
4. Compile Java: `javac --release 8 -cp android.jar` on `MainActivity.java`.
5. Convert to Dalvik bytecode: `d8 --release --min-api 24` to make
   `classes.dex`, then add it to the APK.
6. Align: `zipalign -f -p 4` (always before signing).
7. Sign: `apksigner sign` with a debug keystore kept outside this repo.
8. Verify: `apksigner verify --verbose` and `aapt2 dump badging` to confirm
   the package name, app label, version and launchable activity.

Note: the APK is signed with a debug key, which is fine for direct sharing
and testing. Publishing on the Play Store would need a Play developer
account and a release signing key.
