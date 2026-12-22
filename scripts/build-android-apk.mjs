import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = process.cwd();
const DIST_DIR = path.join(ROOT, 'dist');
const ANDROID_DIR = path.join(ROOT, 'android');
const ASSETS_DIR = path.join(ANDROID_DIR, 'app', 'src', 'main', 'assets');
const ROOT_APK = path.join(ROOT, 'secfactor-chat.apk');

const TOOLS_DIR = path.join(os.homedir(), 'android-tools');
const JAVA_HOME = process.env.JAVA_HOME || path.join(TOOLS_DIR, 'jdk');
const ANDROID_HOME = process.env.ANDROID_HOME || path.join(TOOLS_DIR, 'sdk');
const GRADLE_BIN = process.env.GRADLE_BIN || path.join(TOOLS_DIR, 'gradle', 'gradle-8.11.1', 'bin', 'gradle');

if (!fs.existsSync(JAVA_HOME)) {
  throw new Error(`JDK not found at ${JAVA_HOME}`);
}
if (!fs.existsSync(ANDROID_HOME)) {
  throw new Error(`Android SDK not found at ${ANDROID_HOME}`);
}
if (!fs.existsSync(GRADLE_BIN)) {
  throw new Error(`Gradle binary not found at ${GRADLE_BIN}`);
}

const env = {
  ...process.env,
  JAVA_HOME,
  ANDROID_HOME,
  ANDROID_SDK_ROOT: ANDROID_HOME,
  PATH: `${path.join(JAVA_HOME, 'bin')}:${path.dirname(GRADLE_BIN)}:${path.join(ANDROID_HOME, 'platform-tools')}:${process.env.PATH || ''}`,
};

console.log('1. Building web assets...');
execFileSync('npm', ['run', 'build'], { cwd: ROOT, stdio: 'inherit', env });

if (!fs.existsSync(path.join(DIST_DIR, 'index.html'))) {
  throw new Error('dist/index.html missing after build.');
}
if (!fs.existsSync(path.join(DIST_DIR, 'firebase-applet-config.json'))) {
  fs.copyFileSync(
    path.join(ROOT, 'firebase-applet-config.json'),
    path.join(DIST_DIR, 'firebase-applet-config.json'),
  );
}

console.log('2. Syncing assets into Android app...');
fs.rmSync(ASSETS_DIR, { recursive: true, force: true });
fs.mkdirSync(ASSETS_DIR, { recursive: true });
fs.cpSync(DIST_DIR, ASSETS_DIR, { recursive: true, force: true });

fs.writeFileSync(
  path.join(ANDROID_DIR, 'local.properties'),
  `sdk.dir=${ANDROID_HOME.replace(/\\/g, '\\\\')}\n`,
  'utf8',
);

console.log('3. Compiling debug APK via Gradle...');
execFileSync(GRADLE_BIN, ['--no-daemon', 'assembleDebug'], {
  cwd: ANDROID_DIR,
  stdio: 'inherit',
  env,
});

const builtApk = path.join(ANDROID_DIR, 'app', 'build', 'outputs', 'apk', 'debug', 'app-debug.apk');
if (!fs.existsSync(builtApk)) {
  throw new Error(`Expected APK not found at ${builtApk}`);
}

fs.copyFileSync(builtApk, ROOT_APK);
const stat = fs.statSync(ROOT_APK);
console.log(`4. Compiled APK written to ${ROOT_APK} (${(stat.size / (1024 * 1024)).toFixed(2)} MB)`);
