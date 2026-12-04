Name:           nobara-security-suite
Version:        1.1.0
Release:        1%{?dist}
Summary:        Unified local Linux security command center
License:        MIT
URL:            https://github.com
Source0:        https://github.com%{version}/nobara-security-suite-v%{version}.tar.gz
BuildArch:      noarch
Requires:       python3 python3-pip libpcap libnotify valkey

%description
Central command dashboard for local network telemetry, encryption, protocol labs, multi-port honeypots, LAN auditing, and active log defense.

%prep
%autosetup -n %{name}-v%{version}

%install
mkdir -p %{buildroot}/opt/%{name}
cp -r * %{buildroot}/opt/%{name}/

%files
%license LICENSE
/opt/%{name}
