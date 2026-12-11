const path = require('path');

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== 'win32') return;
  const { rcedit } = require('rcedit');
  const exePath = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.exe`);
  const iconPath = path.join(__dirname, '..', 'assets', 'icon.ico');

  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      await new Promise((r) => setTimeout(r, 700 * attempt));
      await rcedit(exePath, { icon: iconPath });
      console.log(`Embedded icon into ${exePath}`);
      return;
    } catch (err) {
      if (attempt === 4) {
        console.warn(`Warning: could not embed .exe icon (${err.message}); continuing build.`);
      }
    }
  }
};
