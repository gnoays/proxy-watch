from collections.abc import Callable, Mapping
from types import TracebackType
from typing import (
    ClassVar,
    Literal,
    TypeAlias,
    TypedDict,
)

Precedence: TypeAlias = Literal["before-system", "after-system", "ignore", "only"]

class ProxyWatchError(Exception):
    code: str
    """An ``ERR_*`` code.

    ``ERR_CGI_HTTP_PROXY`` from ``read``/``watch`` when ``env`` is a CGI request's (a non-empty
    ``REQUEST_METHOD``) holding ``http_proxy``, unless ``precedence="ignore"``, which does not
    layer it -- though on Linux a KDE setting that names environment variables
    (``ProxyType=4``) still reads the process's own.

    ``ERR_PROXY_ENTRY_UNUSABLE`` from ``route`` when the entry for the URL's scheme was
    dropped, or when the PAC setting in force is ``unusable``, so the request goes nowhere
    rather than direct.
    """

class InvalidArgValueError(ProxyWatchError, ValueError):
    """An argument out of range or of an unknown name; ``code`` is ``ERR_INVALID_ARG_VALUE``."""

SourceName: TypeAlias = Literal[
    "registry",
    "registry-lan",
    "group-policy",
    "winhttp-default",
    "system-configuration-setup",
    "system-configuration-state",
    "cfnetwork-system-settings",
    "gsettings",
    "kioslaverc",
    "kioslaverc-env",
    "portal",
    "connectivity-manager",
    "env",
    "caller",
]

StoreName: TypeAlias = Literal[
    "registry",
    "group-policy",
    "winhttp-default",
    "system-configuration",
    "gsettings",
    "kioslaverc",
    "connectivity-manager",
]
"""A store whose change notification a watcher could not set up or lost."""

RejectionKind: TypeAlias = Literal[
    "invalid-proxy-endpoint",
    "invalid-bypass-pattern",
    "unknown-proxy-scheme",
    "unsupported-mapping",
]

RejectionSource: TypeAlias = Literal[
    "proxy-server",
    "bypass-list",
    "environment-variable",
    "kioslaverc",
    "gsettings",
    "system-configuration",
    "proxy-info",
    "internet-settings",
]

PasswordState: TypeAlias = Literal["present", "absent", "not-read", "in-keychain"]
""""not-read" is GNOME's stored password, which is not read; "in-keychain" is macOS's."""

Effective: TypeAlias = Literal["direct", "manual", "pac", "auto-detect"]

Pac: TypeAlias = Literal["none", "native", "quickjs", "auto"]

class Route:
    """``steps`` holds "direct" or proxy URLs."""

    kind: Literal["steps", "pac", "pac-inline", "wpad"]
    steps: list[str] | None
    pac_url: str | None
    script: str | None
    engine: Literal["none", "native", "quickjs"]
    """Who answered: "native" the OS's PAC engine, "quickjs" QuickJS in this process, "none"
    no PAC engine. Two engines can answer one script differently."""

class PacPolicy:
    """What QuickJS runs a script under; each argument left out keeps its default.

    The defaults answer a script that asks where it runs as if off every network --
    ``myIpAddress()`` is 127.0.0.1, ``dnsResolve`` answers None, local time is UTC -- so a
    script that chooses a proxy by network goes direct unless these say where the machine is.

    ``timeout`` is in seconds, above 0 and up to 60 (default 5); ``utc_offset_seconds`` is
    east of UTC, within a day. A value out of range raises ``InvalidArgValueError``, and a ``utc_offset_seconds`` past 32 bits raises
    ``OverflowError``. The OS's engine takes none of these. Two policies compare equal
    when every setting is; a policy is not hashable.
    """

    __hash__: ClassVar[None] = None  # type: ignore[assignment]

    def __init__(
        self,
        *,
        my_ip_address: str | None = None,
        resolve_dns: bool | None = None,
        allow_internal_addresses: bool | None = None,
        utc_offset_seconds: int | None = None,
        timeout: float | None = None,
    ) -> None: ...

class Rejected:
    """One value a store held that a snapshot dropped. Compares and hashes by value."""

    kind: RejectionKind
    source: RejectionSource
    """What the value was read as."""
    key: str | None
    """The variable or key, such as ``https_proxy``; ``None`` for "proxy-server" and
    "bypass-list"."""
    value: str

class Diagnostics:
    """Where a snapshot's answer came from, without the proxy addresses or credentials.
    Compares and hashes by value."""

    os_readable: bool
    sources: list[SourceName]
    unreadable: list[SourceName]
    rejected: list[Rejected]
    """Values the stores held but the snapshot dropped (settings that silently stopped
    applying): from every source, from the settings beside the one in effect, and
    values no setting can carry, such as a KDE ``ProxyType`` KDE does not know."""

class RejectedDict(TypedDict):
    kind: RejectionKind
    source: RejectionSource
    key: str | None
    value: str

class UseEntryDict(TypedDict):
    kind: Literal["use"]
    scheme: Literal["http", "https", "socks4", "socks4a", "socks5", "socks5h"]
    """The protocol spoken to the proxy: "http" where the value names none, except in a
    "socks" slot."""
    host: str
    port: int
    username: str | None
    password: str | None
    password_state: PasswordState | None
    """``None`` without a username."""

class DisabledEntryDict(TypedDict):
    kind: Literal["disabled"]

class UnusableDict(TypedDict):
    """A proxy or PAC the source named that could not be read; ``rejected`` says why."""

    kind: Literal["unusable"]
    rejected: RejectedDict

EntryDict: TypeAlias = UseEntryDict | DisabledEntryDict | UnusableDict

class BypassDict(TypedDict):
    patterns: list[str]
    """Each rule as text. A bare name from a Windows, macOS or Android list matches that host
    alone; given back as ``route()``'s ``bypass`` it also matches the host's subdomains."""
    implicit: Literal["broad", "wininet", "cfnetwork", "empty"]
    exclude_simple_hostnames: bool
    reversed_exceptions: bool
    rejected: list[RejectedDict]

class ManualDict(TypedDict):
    proxies: dict[str, EntryDict]
    """Keyed by "http", "https", "ftp", "socks" or "all"."""
    bypass: BypassDict

class PacUrlDict(TypedDict):
    kind: Literal["url"]
    url: str

class PacInlineDict(TypedDict):
    kind: Literal["inline"]
    script: str

class SettingsDict(TypedDict):
    auto_detect: bool
    pac: PacUrlDict | PacInlineDict | UnusableDict | None
    manual: ManualDict | None

class SourceDict(TypedDict):
    source: SourceName
    settings: SettingsDict
    effective: Effective
    rejected: list[RejectedDict]
    """The source's drops outside its bypass list."""

class SnapshotDict(TypedDict):
    effective: Effective
    """The first source's, or "direct" where there is no source."""
    sources: list[SourceDict]
    unreadable: list[SourceName]
    rejected: list[RejectedDict]
    """Every source's drops, bypass lists included, as in ``diagnostics()``."""
    os_readable: bool

class Health:
    """How changes reach a watcher. Compares by value."""

    degraded: list[StoreName]
    """Stores whose change notification could not be set up or was lost. A change there
    arrives only by ``poll_interval``. Entries are added, not removed."""
    has_live_notifications: bool
    """At least one OS change notification is live. Once ``False``, it stays ``False``."""
    poll_interval: float | None
    """``poll_interval`` in seconds as given to ``watch()``, before it is raised to 0.2;
    ``None`` without one."""

class Snapshot:
    def route(
        self,
        url: str,
        *,
        pac: Pac = "none",
        script: str | None = None,
        wpad: bool = False,
        policy: PacPolicy | None = None,
        bypass: str | None = None,
    ) -> Route:
        """Where a request to ``url`` goes.

        ``pac`` names who runs a PAC configuration. "none" (the default): nobody, and the
        route is "pac", "pac-inline" or "wpad". "native": the OS's engine -- WinHTTP,
        CFNetwork, Android's PAC service -- with real DNS; it downloads a PAC URL, runs a body
        only on macOS and iOS, and runs WPAD only with ``wpad`` on Windows, macOS and iOS.
        "quickjs": QuickJS in this process under ``policy``, for a body -- the configuration's
        own or ``script``; built for x86-64 and AArch64 Windows, Linux and macOS and for ARMv7
        Linux with glibc, ``ERR_PAC_ENGINE_UNAVAILABLE`` elsewhere. "auto": the OS's engine
        where it has one for the setting in effect, else QuickJS, else the caller's route;
        chosen before anything runs, so an engine's failure is raised, not retried on the
        other.

        ``script`` is a PAC body the caller fetched, up to 1 MiB, run in place of the
        configuration's; one no engine here can run raises ``ERR_PAC_ENGINE_UNAVAILABLE``.
        Under a configuration that is not PAC or WPAD it is not run, and the configuration
        answers; a script of the program's own goes in ``auto_config`` instead.
        ``wpad`` lets the OS discover a script (Windows, macOS, iOS); WinHTTP remembers a miss
        for the life of the process, answering direct until it restarts. ``script`` with
        "none", and ``wpad`` with "none" or "quickjs", raise ``ERR_INVALID_ARG_VALUE``.

        ``bypass`` lists destinations sent direct whatever the configuration says, checked
        before it so a bypassed destination runs no PAC script: ``no_proxy``'s grammar and
        matching (".corp.example,10.0.0.0/8,host:port,*"), with no implicit set, so
        localhost goes direct only when listed. It adds exclusions; it cannot send through a
        proxy what the configuration sends direct. An entry that does not parse raises
        ``ERR_INVALID_ARG_VALUE``.

        The GIL is released while an engine runs. QuickJS's ``Date`` takes local time from the
        C library. glibc reads ``TZ`` as the interpreter starts (its ``time`` module calls
        ``tzset``) and again only at ``time.tzset()``, so a ``TZ`` set in ``os.environ`` later
        takes effect after that call. Another C library can read ``TZ`` while the engine runs,
        which an ``os.environ`` write from another thread can race.
        """

    def diagnostics(self) -> Diagnostics: ...
    def to_dict(self) -> SnapshotDict:
        """The whole configuration as plain dicts and lists, every setting in effect or not."""

class Watcher:
    """A running watch. Use it as a context manager, or call ``close()``."""

    def current(self) -> Snapshot:
        """The latest configuration, layered with the environment captured at the start.
        After ``close()`` it raises with ``code`` ``ERR_WATCHER_CLOSED``, after the watch stops
        on its own with ``ERR_PROXY_WATCH``, and in a child of ``fork`` with ``ERR_FORKED``."""

    def health(self) -> Health:
        """How changes reach this watcher. Raises as ``current()`` does."""

    def close(self) -> None:
        """Stop watching and wait for the watch thread. Safe to call more than once, and from
        ``on_change``."""

    def __enter__(self) -> Watcher: ...  # noqa: PYI034
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

def read(
    *,
    env: Mapping[str, str] | None = None,
    precedence: Precedence | None = None,
    auto_config: Mapping[str, str] | None = None,
) -> Snapshot:
    """Read the OS settings and the environment once.

    ``env`` is the mapping to read ``*_proxy`` from, ``os.environ`` when omitted.
    ``precedence`` is "before-system" (the default), "after-system", "ignore" or "only".
    "only" reads no OS settings: the configuration is ``env``'s alone, or
    ``auto_config``'s, ``os_readable`` is ``False``, and the answer is the same on every
    machine. A ``*_proxy`` that does not parse is in ``rejected``, and its scheme raises
    ``ERR_PROXY_ENTRY_UNUSABLE`` rather than going direct.

    With "only" alone, and not beside ``env``, ``auto_config`` is a PAC configuration of
    the caller's, ``{"url": ...}`` (``http:``, ``https:`` or ``file:``) or ``{"script": ...}``
    (up to 1 MiB); its source is "caller". ``route()`` answers it as it answers a PAC the OS
    holds. Anything else raises with ``code`` ``ERR_INVALID_ARG_VALUE``, or
    ``ERR_INVALID_URL`` for a URL that does not parse.
    """

def watch(
    on_change: Callable[[ProxyWatchError | None, Snapshot | None], object],
    *,
    env: Mapping[str, str] | None = None,
    precedence: Precedence | None = None,
    poll_interval: float | None = None,
) -> Watcher:
    """Watch the OS settings, calling ``on_change(err, snapshot)`` after each change on a
    thread of the watcher's own. A watch that stops on its own calls it a last time with
    ``ERR_PROXY_WATCH``.

    ``env`` and ``precedence`` are as for ``read()``, captured once; "only" raises with
    ``code`` ``ERR_INVALID_ARG_VALUE``, as it reads nothing to watch. ``poll_interval``
    (seconds) also re-reads on that interval. Without it, where the OS gives no change
    notification, a watch fails to start (iOS, Android below API 26 or where in-memory code
    loading is refused) or starts and keeps the first settings it reads (a Flatpak or Snap
    sandbox, a Linux process that cannot open the D-Bus session bus). On
    GNOME the interval helps that process only while its ``XDG_RUNTIME_DIR`` is the desktop
    session's: with another one, or none, dconf keeps answering with the values the process
    first read. Anything under 0.2, zero included, is raised to 0.2, and anything past the
    longest wait the OS's timer takes is that wait; ``None`` turns the timer off. A negative, infinite or NaN value
    raises ``InvalidArgValueError``, a ``ValueError``, and an ``on_change`` that is not callable
    ``TypeError``. ``on_change`` can run before this returns.
    """
