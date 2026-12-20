# splitun RPM spec.
#
# The GitHub Actions workflow builds this spec on an Ubuntu runner: the
# packages named by BuildRequires below are provided there by apt
# (rpm, build-essential, pkg-config, libopenconnect-dev, clang, libclang-dev)
# and rpmbuild is invoked with --nodeps. BuildRequires use openSUSE package
# names so the same spec can also be built in an openSUSE environment.

%global _unitdir /usr/lib/systemd/system
%global _sysusersdir /usr/lib/sysusers.d
%global _tmpfilesdir /usr/lib/tmpfiles.d
%global splitun_libexecdir /usr/libexec/splitun
%global debug_package %{nil}

Name:           splitun
Version:        0.1.0
Release:        5%{?dist}
Summary:        OpenConnect split-tunnel client with domain and app routing

License:        GPL-3.0-only
URL:            https://github.com/red-blakTree/SplitTun
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  clang-devel
BuildRequires:  gcc
BuildRequires:  openconnect-devel
BuildRequires:  pkg-config

Requires:       nftables
Requires:       systemd

%description
SplitTun is an OpenConnect (AnyConnect-compatible) client for Linux. It
routes traffic by domain name or application through split-tunnel nftables
and policy routing rules, terminates the tunnel with the system
libopenconnect, and provides a loopback-only Web management UI.

%prep
%setup -q

%build
cargo build --release --locked --workspace

%install
install -Dm0755 target/release/splitun-daemon %{buildroot}%{splitun_libexecdir}/splitun-daemon
install -Dm0755 target/release/splitun-launch %{buildroot}%{_bindir}/splitun-launch
install -Dm0755 target/release/splitun-web %{buildroot}%{_bindir}/splitun-web
install -Dm0644 systemd/splitun.socket %{buildroot}%{_unitdir}/splitun.socket
install -Dm0644 systemd/splitun.service %{buildroot}%{_unitdir}/splitun.service
install -Dm0644 systemd/splitun-web.service %{buildroot}%{_unitdir}/splitun-web.service
install -Dm0644 systemd/splitun-sysusers.conf %{buildroot}%{_sysusersdir}/splitun.conf
install -Dm0644 systemd/splitun-tmpfiles.conf %{buildroot}%{_tmpfilesdir}/splitun.conf

%post
if [ -x /usr/bin/systemd-sysusers ]; then
    /usr/bin/systemd-sysusers %{_sysusersdir}/splitun.conf >/dev/null 2>&1 || :
fi
if [ -x /usr/bin/systemd-tmpfiles ]; then
    /usr/bin/systemd-tmpfiles --create %{_tmpfilesdir}/splitun.conf >/dev/null 2>&1 || :
fi
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
fi

%preun
if [ "$1" -eq 0 ] && [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl --no-reload disable --now splitun.socket splitun.service splitun-web.service >/dev/null 2>&1 || :
fi

%postun
if [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md docs/outline.md docs/web-api.md
%dir %{splitun_libexecdir}
%{splitun_libexecdir}/splitun-daemon
%{_bindir}/splitun-launch
%{_bindir}/splitun-web
%{_unitdir}/splitun.socket
%{_unitdir}/splitun.service
%{_unitdir}/splitun-web.service
%{_sysusersdir}/splitun.conf
%{_tmpfilesdir}/splitun.conf

%changelog
* Sun Dec 20 2026 red_blackTree <binarytreerust@outlook.com> - 0.1.0-5
- Lock Web sessions after five minutes of inactivity
- Add Flatpak application-ID rules
- Create /sys/fs/cgroup/splitun when starting the daemon
* Thu Dec 17 2026 red_blackTree <binarytreerust@outlook.com> - 0.1.0-4
- Correct source addresses of split-tunnel traffic with SNAT
* Thu Dec 17 2026 red_blackTree <binarytreerust@outlook.com> - 0.1.0-3
- Redact connection and access destinations from logs


* Thu Dec 17 2026 red_blackTree <binarytreerust@outlook.com> - 0.1.0-2
- Support username and password sent in separate authentication forms

* Thu Dec 17 2026 red_blackTree <binarytreerust@outlook.com> - 0.1.0-1
- Initial package
