Name:           globalprotect-client
Version:        @VERSION@
Release:        1%{?dist}
Summary:        Command-line client for Palo Alto Networks GlobalProtect VPN
License:        LGPL-2.1-only AND BSD-2-Clause
URL:            https://github.com/josephok/globalprotect-client
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  meson >= 1.1
BuildRequires:  pkgconfig(gnutls)
BuildRequires:  pkgconfig(libxml-2.0)
BuildRequires:  pkgconfig(p11-kit-1)
BuildRequires:  pkgconfig(zlib)
Requires:       vpnc-script

%description
A standalone, GlobalProtect-only VPN client derived from OpenConnect. It is
built as a single executable, gp, and supports TLS and ESP/UDP transports.

%prep
%autosetup
cp src/json/LICENSE LICENSE.json-parser

%build
%meson -Dvpnc_script=/etc/vpnc/vpnc-script \
       -Dpkcs11=enabled -Dstoken=disabled -Dyubikey=disabled
%meson_build

%install
%meson_install

%files
%license LICENSE
%license LICENSE.json-parser
%doc README.md
%{_bindir}/gp
%{_mandir}/man8/gp.8*

%changelog
* Wed Dec 30 2026 Joseph Wu <wuyonggao@gmail.com> - 0.5.0-1
- Update to 0.5.0

* Tue Dec 22 2026 Joseph Wu <wuyonggao@gmail.com> - 0.4.0-1
- Update to 0.4.0

* Mon Dec 07 2026 Joseph Wu <wuyonggao@gmail.com> - 0.3.0-1
- Update to 0.3.0

* Mon Nov 30 2026 Joseph Wu <wuyonggao@gmail.com> - 0.2.0-1
- Update to 0.2.0

* Thu Nov 12 2026 Joseph Wu <wuyonggao@gmail.com> - 0.1.0-1
- Initial package
