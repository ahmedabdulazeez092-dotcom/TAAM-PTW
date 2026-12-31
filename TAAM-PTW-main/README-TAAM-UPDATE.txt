TAAM PTW – Latest Approved Login Interface + Golden Safety Rules

Package contents:
- index.html: application with the approved login design and the 12 Golden Safety Rules displayed below it.
- login-hero.webp: approved TAAM / TotalEnergies login artwork.
- golden-rules.webp: Golden Safety Rules poster.
- TAAM-PTW-CLOSED-TODAY-YESTERDAY-FIX.sql: SQL update for showing permits closed today/yesterday in the board history.

GitHub Pages update:
1. Upload index.html, login-hero.webp, and golden-rules.webp to the ROOT of the existing TAAM-PTW repository.
2. Replace index.html if prompted; add the two image files.
3. Keep config.js, manifest.webmanifest, icons/, and all other existing files unchanged.
4. Commit to main and wait for the GitHub Pages deployment to complete.

Database:
- Do not run the SQL file again if the closed-today/yesterday board function has already been updated successfully.
- If it has not been applied, review and run it once in Supabase SQL Editor.

The login form continues to use the existing Supabase login and PA account request flow. Existing board functionality is retained.
