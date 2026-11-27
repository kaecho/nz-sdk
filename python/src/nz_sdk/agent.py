"""High-level NezhaAgent SDK orchestrator and SyncNezhaAgent wrapper."""

from __future__ import annotations

import asyncio
import inspect
import logging
import signal
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

import grpc

from .client import (
    DEFAULT_RPC_TIMEOUT,
    NezhaClient,
    host_state_to_proto,
    proto_to_task_request,
    task_response_to_proto,
)
from .config import AgentConfig
from .doh import DoHResolver
from .metrics.collector import PsutilCollector
from .metrics.geoip import select_primary_ip
from .tasks import (
    INLINE_TASK_TYPES,
    LONG_LIVED_TASK_TYPES,
    ConfigReloadManager,
    TaskDispatcher,
    UpgradeHook,
)
from .tasks.probes import _split_host_port
from .types import (
    GeoIPInfo,
    HostInfo,
    HostState,
    SystemCollector,
    TaskHandler,
    TaskRequest,
    TaskResponse,
    TaskType,
)

logger = logging.getLogger(__name__)

DEFAULT_HOST_REPORT_INTERVAL = 600.0  # 10 minutes
DEFAULT_TEARDOWN_GRACE = 10.0


async def _call_hook(fn: Callable[..., Any] | None, *args: Any) -> None:
    if fn is None:
        return
    try:
        res = fn(*args)
        if inspect.isawaitable(res):
            await res
    except Exception as exc:
        logger.debug("Agent hook %r raised error: %s", fn, exc)


class NezhaAgent:
    """Async-first programmatic Nezha monitoring agent SDK."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        collector: SystemCollector | None = None,
        task_handlers: dict[TaskType, TaskHandler] | None = None,
        on_connected: Callable[[int], Awaitable[None] | None] | None = None,
        on_disconnected: Callable[[Exception | None], Awaitable[None] | None] | None = None,
        on_state_reported: Callable[[HostState], Awaitable[None] | None] | None = None,
        on_host_reported: Callable[[HostInfo, int], Awaitable[None] | None] | None = None,
        on_geoip_reported: Callable[[GeoIPInfo], Awaitable[None] | None] | None = None,
        on_task: Callable[[TaskRequest], Awaitable[None] | None] | None = None,
        on_config_reload: Callable[[AgentConfig], Awaitable[None] | None] | None = None,
        on_config_save: Callable[[AgentConfig], Awaitable[None] | None] | None = None,
        on_upgrade: UpgradeHook | None = None,
        host_report_interval: float = DEFAULT_HOST_REPORT_INTERVAL,
        root_certificates: bytes | None = None,
        doh_resolver: DoHResolver | None = None,
    ) -> None:
        cfg = config.clone()
        cfg.ensure_uuid()
        cfg.validate(require_uuid=True)

        self._config: AgentConfig = cfg
        self._collector: SystemCollector = collector if collector is not None else PsutilCollector()
        self._host_report_interval = host_report_interval
        self._root_certificates = root_certificates
        self._custom_doh_resolver = doh_resolver
        self._doh_resolver: DoHResolver = (
            doh_resolver
            if doh_resolver is not None
            else DoHResolver(
                cfg.doh_servers,
                fallback_system_dns=cfg.doh_fallback_system_dns,
                root_certificates=root_certificates,
            )
        )

        self._on_connected = on_connected
        self._on_disconnected = on_disconnected
        self._on_state_reported = on_state_reported
        self._on_host_reported = on_host_reported
        self._on_geoip_reported = on_geoip_reported
        self._on_task = on_task
        self._on_config_reload = on_config_reload
        self._on_config_save = on_config_save

        self._connected: bool = False
        self._dashboard_boot_time: int = 0
        self._country_code: str = ""
        self._geoip_reported: bool = False
        self._last_primary_ip: str = ""

        self._stop_event: asyncio.Event | None = None
        self._reload_event: asyncio.Event | None = None
        self._supervisor_task: asyncio.Task[None] | None = None
        self._host_refresh_lock: asyncio.Lock | None = None

        self._reload_manager = ConfigReloadManager(
            get_config=lambda: self._config,
            save_config_fn=self._persist_reloaded_config,
            swap_config_fn=self._swap_reloaded_config,
        )
        self._dispatcher = TaskDispatcher(
            get_config=lambda: self._config,
            reload_manager=self._reload_manager,
            custom_handlers=task_handlers,
            on_upgrade=on_upgrade,
        )

    @property
    def config(self) -> AgentConfig:
        """Current active runtime configuration snapshot."""
        return self._config

    @property
    def connected(self) -> bool:
        """True while registered with active telemetry/task streams."""
        return self._connected

    @property
    def dashboard_boot_time(self) -> int:
        """Last ``dashboard_boot_time`` reported by the dashboard."""
        return self._dashboard_boot_time

    @property
    def country_code(self) -> str:
        """Last ISO-3166-1 alpha-2 country code resolved by the dashboard."""
        return self._country_code

    async def collect_host(self) -> HostInfo:
        """Collect a one-shot ``HostInfo`` snapshot using the configured collector."""
        return await self._collector.collect_host(self._config)

    async def collect_state(self) -> HostState:
        """Collect a one-shot ``HostState`` snapshot using the configured collector."""
        return await self._collector.collect_state(self._config)

    async def collect_geoip(self) -> GeoIPInfo | None:
        """Collect a one-shot ``GeoIPInfo`` snapshot using the configured collector."""
        return await self._collector.collect_geoip(self._config)

    async def _persist_reloaded_config(self, new_cfg: AgentConfig) -> None:
        if self._on_config_save is not None:
            res = self._on_config_save(new_cfg)
            if inspect.isawaitable(res):
                await res
        elif new_cfg.config_path is not None:
            await asyncio.to_thread(new_cfg.save)

    async def _swap_reloaded_config(self, new_cfg: AgentConfig) -> None:
        self._config = new_cfg.clone()
        self._geoip_reported = False
        self._last_primary_ip = ""
        if self._custom_doh_resolver is None:
            self._doh_resolver = DoHResolver(
                self._config.doh_servers,
                fallback_system_dns=self._config.doh_fallback_system_dns,
                root_certificates=self._root_certificates,
            )
        if self._config.debug:
            logging.getLogger("nz_sdk").setLevel(logging.DEBUG)
        await _call_hook(self._on_config_reload, self._config)
        if self._reload_event is not None:
            self._reload_event.set()

    def _ensure_loop_primitives(self) -> None:
        if self._stop_event is None:
            self._stop_event = asyncio.Event()
        if self._reload_event is None:
            self._reload_event = asyncio.Event()
        if self._host_refresh_lock is None:
            self._host_refresh_lock = asyncio.Lock()

    async def start(self) -> None:
        """Start the agent supervisor loop in a background ``asyncio.Task``."""
        if self._supervisor_task is not None and not self._supervisor_task.done():
            return
        self._stop_event = asyncio.Event()
        self._reload_event = asyncio.Event()
        self._host_refresh_lock = asyncio.Lock()
        loop = asyncio.get_running_loop()
        self._supervisor_task = loop.create_task(self._supervise())

    async def stop(self, timeout: float = DEFAULT_TEARDOWN_GRACE) -> None:
        """Gracefully stop the agent, close streams, and clean up background tasks."""
        await self._reload_manager.cancel_pending()
        if self._stop_event is not None:
            self._stop_event.set()

        task = self._supervisor_task
        self._supervisor_task = None
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(task, timeout=timeout)
            except asyncio.TimeoutError:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            except asyncio.CancelledError:
                pass

        close_collector = getattr(self._collector, "close", None)
        if callable(close_collector):
            res = close_collector()
            if inspect.isawaitable(res):
                await res

    async def run_forever(self) -> None:
        """Run the agent in the current coroutine until ``stop()`` or cancellation."""
        self._stop_event = asyncio.Event()
        self._reload_event = asyncio.Event()
        self._host_refresh_lock = asyncio.Lock()
        try:
            await self._supervise()
        except asyncio.CancelledError:
            await self.stop()
            raise
        finally:
            await self._reload_manager.cancel_pending()
            close_collector = getattr(self._collector, "close", None)
            if callable(close_collector):
                res = close_collector()
                if inspect.isawaitable(res):
                    await res

    async def run(self) -> None:
        """Alias for ``run_forever()``."""
        await self.run_forever()

    def run_sync(self) -> None:
        """Run the agent synchronously in a blocking call until interrupted."""
        try:
            asyncio.run(self.run_forever())
        except KeyboardInterrupt:
            pass

    async def __aenter__(self) -> NezhaAgent:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    async def _wait_interruptible(self, seconds: float) -> None:
        assert self._stop_event is not None and self._reload_event is not None
        if seconds <= 0 or self._stop_event.is_set() or self._reload_event.is_set():
            return
        t_stop = asyncio.create_task(self._stop_event.wait())
        t_reload = asyncio.create_task(self._reload_event.wait())
        try:
            await asyncio.wait(
                {t_stop, t_reload},
                timeout=seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            t_stop.cancel()
            t_reload.cancel()
            await asyncio.gather(t_stop, t_reload, return_exceptions=True)

    async def _supervise(self) -> None:
        assert self._stop_event is not None and self._reload_event is not None

        while not self._stop_event.is_set():
            self._reload_event.clear()
            cfg = self._config.clone()
            session_err: Exception | None = None
            reloaded = False

            try:
                reloaded, session_err = await self._run_session(cfg)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                session_err = exc
                logger.warning("Agent session error: %s", exc)

            self._connected = False
            await _call_hook(self._on_disconnected, session_err)

            if self._stop_event.is_set():
                break
            if reloaded or self._reload_event.is_set():
                continue

            await self._wait_interruptible(cfg.reconnect_delay)

    async def _report_host_info(
        self,
        client: NezhaClient,
        cfg: AgentConfig,
    ) -> tuple[HostInfo, int]:
        # CRITICAL: Collect Host BEFORE starting the 10s ReportSystemInfo2 deadline
        host = await self._collector.collect_host(cfg)
        boot_time = await client.report_system_info2(host, timeout=DEFAULT_RPC_TIMEOUT)
        prev = self._dashboard_boot_time
        self._geoip_reported = self._geoip_reported and prev > 0 and boot_time == prev
        self._dashboard_boot_time = boot_time
        await _call_hook(self._on_host_reported, host, boot_time)
        return host, boot_time

    async def _maybe_report_geoip(self, client: NezhaClient, cfg: AgentConfig) -> None:
        try:
            geo = await self._collector.collect_geoip(cfg)
        except Exception as exc:
            logger.debug("GeoIP probe failed: %s", exc)
            return

        if geo is None:
            return

        primary = select_primary_ip(geo.ipv4, geo.ipv6, geo.use6)
        # Skip-when-unchanged optimization (SPEC §2.5)
        if self._geoip_reported and primary and primary == self._last_primary_ip:
            return

        try:
            resp = await client.report_geoip(geo, timeout=DEFAULT_RPC_TIMEOUT)
        except Exception as exc:
            logger.debug("ReportGeoIP RPC failed: %s", exc)
            return

        if resp.dashboard_boot_time > 0:
            self._dashboard_boot_time = resp.dashboard_boot_time
        self._country_code = resp.country_code
        self._geoip_reported = True
        self._last_primary_ip = primary
        await _call_hook(self._on_geoip_reported, resp)

    async def _run_session(self, cfg: AgentConfig) -> tuple[bool, Exception | None]:
        """Run a single connection session. Returns ``(reloaded, error)``."""
        assert (
            self._stop_event is not None
            and self._reload_event is not None
            and self._host_refresh_lock is not None
        )
        stop_event = self._stop_event
        reload_event = self._reload_event
        host_refresh_lock = self._host_refresh_lock

        # Snapshot connection tuple atomically
        client = await NezhaClient.connect(
            cfg.server,
            client_secret=cfg.client_secret,
            client_uuid=cfg.uuid,
            tls=cfg.tls,
            insecure_tls=cfg.insecure_tls,
            root_certificates=self._root_certificates,
            doh=cfg.doh,
            doh_servers=cfg.doh_servers,
            doh_fallback_system_dns=cfg.doh_fallback_system_dns,
            ech=cfg.ech,
            ech_config=cfg.ech_config,
            hide_sni=cfg.hide_sni,
            sni=cfg.sni,
            sni_fallback=cfg.sni_fallback,
            doh_resolver=self._doh_resolver,
        )

        task_stream: Any = None
        state_stream: Any = None
        task_send_lock = asyncio.Lock()
        task_send_closed = False
        long_lived_tasks: set[asyncio.Task[None]] = set()
        worker_tasks: set[asyncio.Task[None]] = set()
        session_err: Exception | None = None

        try:
            # Step 3 & 4: Collect initial Host BEFORE 10s ReportSystemInfo2 timeout
            try:
                _, boot_time = await self._report_host_info(client, cfg)
            except Exception:
                try:
                    host_only, _ = _split_host_port(cfg.server)
                    self._doh_resolver.invalidate(host_only)
                except ValueError:
                    pass
                raise
            self._connected = True
            await _call_hook(self._on_connected, boot_time)

            # Step 5 & 6: Open bidi streams
            task_stream = client.open_request_task()
            state_stream = client.open_report_system_state()

            async def _send_task_result(res: TaskResponse) -> None:
                async with task_send_lock:
                    if task_send_closed:
                        return
                    await task_stream.write(task_response_to_proto(res))

            async def _execute_bg_task(req: TaskRequest) -> None:
                try:
                    res = await self._dispatcher.handle_request_response(req)
                    if res is not None:
                        await _send_task_result(res)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.debug("Task %s (type=%s) failed: %s", req.id, req.type, exc)

            async def _open_iostream() -> Any:
                return client.open_iostream()

            async def _request_task_loop() -> None:
                while not stop_event.is_set() and not reload_event.is_set():
                    msg = await task_stream.read()
                    if msg is grpc.aio.EOF or msg is None:
                        raise EOFError("RequestTask stream reached EOF")
                    req = proto_to_task_request(msg)
                    await _call_hook(self._on_task, req)

                    if req.type in INLINE_TASK_TYPES:
                        res = await self._dispatcher.handle_request_response(req)
                        if res is not None:
                            await _send_task_result(res)
                    elif req.type in LONG_LIVED_TASK_TYPES:
                        lt = asyncio.create_task(
                            self._dispatcher.handle_iostream_task(req, _open_iostream)
                        )
                        long_lived_tasks.add(lt)
                        lt.add_done_callback(long_lived_tasks.discard)
                    else:
                        wt = asyncio.create_task(_execute_bg_task(req))
                        worker_tasks.add(wt)
                        wt.add_done_callback(worker_tasks.discard)

            async def _report_state_loop() -> None:
                last_host_report = time.monotonic()
                last_ip_report = 0.0

                while not stop_event.is_set() and not reload_event.is_set():
                    cur_cfg = self._config
                    state = await self._collector.collect_state(cur_cfg)
                    await state_stream.write(host_state_to_proto(state))

                    receipt = await state_stream.read()
                    if receipt is grpc.aio.EOF or receipt is None:
                        raise EOFError("ReportSystemState stream reached EOF")

                    await _call_hook(self._on_state_reported, state)

                    now = time.monotonic()
                    if now - last_host_report >= self._host_report_interval:
                        last_host_report = now
                        if not host_refresh_lock.locked():
                            async with host_refresh_lock:
                                try:
                                    await self._report_host_info(client, cur_cfg)
                                except Exception as exc:
                                    logger.debug("Periodic ReportSystemInfo2 failed: %s", exc)

                    now = time.monotonic()
                    if not self._geoip_reported or (now - last_ip_report) > cur_cfg.ip_report_period:
                        last_ip_report = now
                        await self._maybe_report_geoip(client, cur_cfg)

                    await self._wait_interruptible(float(cur_cfg.report_delay))

            t_task = asyncio.create_task(_request_task_loop())
            t_state = asyncio.create_task(_report_state_loop())
            t_stop = asyncio.create_task(self._stop_event.wait())
            t_reload = asyncio.create_task(self._reload_event.wait())

            done, pending = await asyncio.wait(
                {t_task, t_state, t_stop, t_reload},
                return_when=asyncio.FIRST_COMPLETED,
            )

            for d in done:
                if d in (t_task, t_state) and not d.cancelled():
                    exc = d.exception()
                    if isinstance(exc, Exception):
                        session_err = exc

            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

            return self._reload_event.is_set(), session_err
        finally:
            # Step 8: Graceful session teardown (bounded by 10s grace)
            # a. Stop accepting new RequestTask sends and CloseSend
            try:
                async with task_send_lock:
                    task_send_closed = True
                    if task_stream is not None:
                        try:
                            await task_stream.done_writing()
                        except Exception:
                            pass
            except Exception:
                pass

            # b. Cancel all active long-lived IOStream tasks & worker tasks
            all_bg = list(long_lived_tasks) + list(worker_tasks)
            for t in all_bg:
                if not t.done():
                    t.cancel()
            if all_bg:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*all_bg, return_exceptions=True),
                        timeout=3.0,
                    )
                except asyncio.TimeoutError:
                    pass

            # c. CloseSend on ReportSystemState and drain server Recv() to EOF
            if state_stream is not None:
                try:
                    await state_stream.done_writing()
                except Exception:
                    pass

                async def _drain_state() -> None:
                    while True:
                        try:
                            msg = await state_stream.read()
                        except Exception:
                            return
                        if msg is grpc.aio.EOF or msg is None:
                            return

                try:
                    await asyncio.wait_for(_drain_state(), timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass
                try:
                    state_stream.cancel()
                except Exception:
                    pass

            if task_stream is not None:
                try:
                    task_stream.cancel()
                except Exception:
                    pass

            await client.close(grace=2.0)


class SyncNezhaAgent:
    """Thread-backed synchronous wrapper around ``NezhaAgent``."""

    def __init__(self, config: AgentConfig, **kwargs: Any) -> None:
        self._agent = NezhaAgent(config, **kwargs)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._started_event = threading.Event()
        self._stopped_event = threading.Event()

    @property
    def agent(self) -> NezhaAgent:
        return self._agent

    @property
    def config(self) -> AgentConfig:
        return self._agent.config

    @property
    def connected(self) -> bool:
        return self._agent.connected

    @property
    def dashboard_boot_time(self) -> int:
        return self._agent.dashboard_boot_time

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._started_event.clear()
        self._stopped_event.clear()

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                loop.run_until_complete(self._agent.start())
                self._started_event.set()
                loop.run_forever()
            finally:
                try:
                    loop.run_until_complete(self._agent.stop())
                except Exception:
                    pass
                loop.close()
                self._stopped_event.set()

        self._thread = threading.Thread(target=_runner, name="nz-sdk-agent", daemon=True)
        self._thread.start()
        self._started_event.wait(timeout=10.0)

    def stop(self, timeout: float = DEFAULT_TEARDOWN_GRACE) -> None:
        loop = self._loop
        if loop is not None and not loop.is_closed():
            fut = asyncio.run_coroutine_threadsafe(self._agent.stop(timeout=timeout), loop)
            try:
                fut.result(timeout=timeout)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def run_forever(self) -> None:
        """Start and block until SIGINT/SIGTERM (when called on main thread) or ``stop()``."""
        self.start()
        stop_flag = threading.Event()

        def _sig_handler(_signum: int, _frame: Any) -> None:
            stop_flag.set()

        prev_handlers: dict[signal.Signals, Any] = {}
        is_main = threading.current_thread() is threading.main_thread()
        if is_main:
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    prev_handlers[sig] = signal.signal(sig, _sig_handler)
                except (ValueError, OSError):
                    pass
        try:
            while not stop_flag.is_set() and not self._stopped_event.is_set():
                stop_flag.wait(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if is_main:
                for orig_sig, prev in prev_handlers.items():
                    try:
                        signal.signal(orig_sig, prev)
                    except (ValueError, OSError):
                        pass
            self.stop()

    def __enter__(self) -> SyncNezhaAgent:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
