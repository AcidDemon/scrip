# Third-party licences

The viewer embeds the files below. For a copied file the SHA-256 is the
upstream file's: the file in `assets/` is byte for byte the same.

Three themes are filled from `templates/default.mustache` in
`highlightjs/base16-highlightjs` at commit
`27a6e6b3e548093b43f5576f98afcf71e696ac5a`, using the base16 schemes in
`tinted-theming/schemes` at commit
`712cbf377a077228b8f21c25a3a42495c705f7ee` on branch `spec-0.11`.

| File | Upstream package or repository | Version or commit | Path in it | Licence as upstream states it | SHA-256 of the file in assets/ |
|---|---|---|---|---|---|
| `assets/highlight.min.js` | `@highlightjs/cdn-assets` | 11.11.1 | `highlight.min.js` | BSD-3-Clause (file header) | c4a399dd6f488bc97a3546e3476747b3e714c99c57b9473154c6fb8d259b9381 |
| `assets/nix.min.js` | `@highlightjs/cdn-assets` | 11.11.1 | `languages/nix.min.js` | BSD-3-Clause (package; file header names no licence) | 8f8766b6bafca94383a080ae3ac8278f5a234c09b16ca7b4d26139b1f1250bf2 |
| `assets/theme-github-light.css` | `highlight.js` | 11.11.1 | `styles/github.min.css` | BSD-3-Clause (package; file header names no licence) | 3a9a5def8b9c311e5ae43abde85c63133185eed4f0d9f67fea4b00a8308cf066 |
| `assets/theme-github-dark.css` | `highlight.js` | 11.11.1 | `styles/github-dark.min.css` | BSD-3-Clause (package; file header names no licence) | 9f208d022102b1d0c7aebfecd8e42ca7997d5de636649d2b31ea63093d809019 |
| `assets/theme-solarized-light.css` | `highlight.js` | 11.11.1 | `styles/base16/solarized-light.min.css` | "~ MIT (or more permissive) [via base16-schemes-source]" (file header) | 226f93ad5a7e7506c14b5f233f141100f1cbbbb1227bf337ed5c7ca78e25275b |
| `assets/theme-solarized-dark.css` | `highlight.js` | 11.11.1 | `styles/base16/solarized-dark.min.css` | "~ MIT (or more permissive) [via base16-schemes-source]" (file header) | 04b57f0ad5f80cd85293bf5425fe354c898622c06c8f62d6c185079ba20ac802 |
| `assets/theme-nord.css` | `highlight.js` | 11.11.1 | `styles/nord.min.css` | BSD-3-Clause (package; file header names no licence) | c7410d495c8bab285472be5836a02c3d828065e34e61bc50902678052fc7b8a9 |
| `assets/theme-catppuccin-latte.css` | `@catppuccin/highlightjs` | 1.0.1 | `css/catppuccin-latte.css` | MIT (package) | 07b1f4de0767e0562b5539dde5b12b7a64dde00ea743b16c8de44db020f026dc |
| `assets/theme-catppuccin-mocha.css` | `@catppuccin/highlightjs` | 1.0.1 | `css/catppuccin-mocha.css` | MIT (package) | 56039566bfee0f4213295b7c66e65d794c3fe4b78808f4031d32481947da32db |
| `assets/theme-catppuccin-frappe.css` | `@catppuccin/highlightjs` | 1.0.1 | `css/catppuccin-frappe.css` | MIT (package) | 144d9aafab709931a7d8a667c8583f495b69c0aaa88e9a209246bca53ae15c97 |
| `assets/theme-catppuccin-macchiato.css` | `@catppuccin/highlightjs` | 1.0.1 | `css/catppuccin-macchiato.css` | MIT (package) | 2e29a92fac1fa68737cc54d64e7ea7bfa7d3944ec543adda0063ebfb5850d94b |
| `assets/theme-dracula.css` | `highlight.js` | 11.11.1 | `styles/base16/dracula.min.css` | "~ MIT (or more permissive) [via base16-schemes-source]" (file header) | 827b0595ff2e5ad9610b51b524de04cf32e729e4485101271f451005faa6e8f4 |
| `assets/theme-everforest-dark.css` | `highlightjs/base16-highlightjs` template and `tinted-theming/schemes` scheme | 27a6e6b3e548093b43f5576f98afcf71e696ac5a (template); 712cbf377a077228b8f21c25a3a42495c705f7ee (scheme, `spec-0.11`) | `templates/default.mustache`; `base16/everforest.yaml` | "~ MIT (or more permissive) [via base16-schemes-source]" (template header); template and scheme MIT | 6bdb3aaa486f4866c6fb9f13d4c10300824c68a6b597f530041ac675eee9a8 |
| `assets/theme-gruvbox-dark.css` | `highlight.js` | 11.11.1 | `styles/base16/gruvbox-dark-medium.min.css` | "~ MIT (or more permissive) [via base16-schemes-source]" (file header) | 007f6c95f9a9e9148e589b9f654bde9413703bcc7bd1ddd6a02855ee1e082dbb |
| `assets/theme-kanagawa.css` | `highlightjs/base16-highlightjs` template and `tinted-theming/schemes` scheme | 27a6e6b3e548093b43f5576f98afcf71e696ac5a (template); 712cbf377a077228b8f21c25a3a42495c705f7ee (scheme, `spec-0.11`) | `templates/default.mustache`; `base16/kanagawa.yaml` | "~ MIT (or more permissive) [via base16-schemes-source]" (template header); template and scheme MIT | 5afeec762fea1f1f9c591b23825319d822b3f39fcbe2ed5641aca2fcf70f533a |
| `assets/theme-one-dark.css` | `highlight.js` | 11.11.1 | `styles/atom-one-dark.min.css` | none named in file; highlight.js package: BSD-3-Clause | 4237ffca7ce6aadb438c457e0a675b125c534bbdda5b87f41f3a1495603bcc9b |
| `assets/theme-rose-pine.css` | `highlightjs/base16-highlightjs` template and `tinted-theming/schemes` scheme | 27a6e6b3e548093b43f5576f98afcf71e696ac5a (template); 712cbf377a077228b8f21c25a3a42495c705f7ee (scheme, `spec-0.11`) | `templates/default.mustache`; `base16/rose-pine.yaml` | "~ MIT (or more permissive) [via base16-schemes-source]" (template header); template and scheme MIT | 3482e45371598db2d90d1dd3d8f18bfb23b4b55f7cfff181a8b9489f98aca2ba |
| `assets/theme-tokyo-night.css` | `highlight.js` | 11.11.1 | `styles/tokyo-night-dark.min.css` | "License: see project LICENSE" (file header); highlight.js package: BSD-3-Clause | 3c24d046d2e1e02b9e8beb641f9dc639c76ff44ad89f0fbac9eab9062d55f51b |

## Licence texts

### highlight.js (BSD-3-Clause)

```text
BSD 3-Clause License

Copyright (c) 2006, Ivan Sagalaev.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

* Neither the name of the copyright holder nor the names of its
  contributors may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### @catppuccin/highlightjs (MIT)

```text
MIT License

Copyright (c) 2021 Catppuccin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### highlightjs/base16-highlightjs (MIT)

```text
MIT License

Copyright (c) 2021 Josh Goebel

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### tinted-theming/schemes (MIT)

```text
Copyright (c) 2022 Tinted Theming (https://github.com/tinted-theming)

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```
