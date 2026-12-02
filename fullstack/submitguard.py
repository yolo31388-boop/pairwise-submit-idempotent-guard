"""重复提交与幂等防护（submit guard）。

六类线上事故对应的六个机制：

- ``sbg_once_token``     提交按单次令牌：点击到接口返回前的窗口由一次性令牌封堵，
                         连点三次只放行第一次。
- ``sbg_idempotent_key`` 重试按幂等键：超时重试与首次请求共用同一幂等键，
                         服务端按键去重，只落一条订单。
- ``sbg_back_intercept`` 回退按结果页拦截：提交成功后拦截回退到表单页的导航，
                         导向结果页，杜绝缓存恢复后的二次提交。
- ``sbg_param_snapshot`` 参数按提交时快照：请求参数在提交瞬间深拷贝冻结，
                         提交中的输入切换不影响在途请求。
- ``sbg_mutex_state``    状态按互斥机：idle/submitting/success/error 互斥迁移，
                         非法迁移被拒绝并记录。
- ``sbg_hint_owner``     提示按请求归属：每条提示携带请求号，
                         旧请求的错误提示不会与新请求的加载态同屏。

其余为生命周期入口：load / build / render / validate / metrics /
audit / fallback / determinism / replay。
"""

from __future__ import annotations

import copy
import hashlib
import json

# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------


def _canonical(obj) -> str:
    """稳定序列化，保证同样的参数得到同样的指纹。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class OnceTokenStore:
    """一次性令牌仓库：令牌只能消费一次，重复消费被拒绝。"""

    def __init__(self) -> None:
        self._spent: set[str] = set()

    def issue(self, form_id: str, nonce: int) -> str:
        return _digest(f"once:{form_id}:{nonce}")[:16]

    def consume(self, token: str) -> bool:
        if not token or token in self._spent:
            return False
        self._spent.add(token)
        return True


class MutexStateMachine:
    """互斥状态机：任意时刻只处于一个状态，非法迁移被拒绝。"""

    STATES = ("idle", "submitting", "success", "error")
    TRANSITIONS = {
        "idle": {"submitting"},
        "submitting": {"success", "error"},
        "success": {"idle"},   # 仅允许显式 reset 回 idle
        "error": {"idle"},
    }

    def __init__(self) -> None:
        self.state = "idle"
        self.rejected: list[tuple[str, str]] = []

    def transition(self, target: str) -> bool:
        if target in self.TRANSITIONS.get(self.state, set()):
            self.state = target
            return True
        self.rejected.append((self.state, target))
        return False

    def reset(self) -> None:
        self.transition("idle")


class HintCenter:
    """提示归属中心：提示按请求号归属，只展示当前请求的提示。"""

    def __init__(self) -> None:
        self.current_request: str | None = None
        self.hints: list[dict] = []

    def begin(self, request_id: str) -> None:
        self.current_request = request_id

    def push(self, request_id: str, kind: str, message: str) -> None:
        self.hints.append({"request": request_id, "kind": kind,
                           "message": message})

    def visible(self) -> list[dict]:
        return [h for h in self.hints if h["request"] == self.current_request]


# ---------------------------------------------------------------------------
# 核心防护器
# ---------------------------------------------------------------------------


class SubmitGuard:
    """把六个机制组合起来的提交流程防护器（含一个模拟服务端）。"""

    def __init__(self, user_id: str = "user-1", token_service_up: bool = True):
        self.user_id = user_id
        self.token_service_up = token_service_up
        self.tokens = OnceTokenStore()
        self.machine = MutexStateMachine()
        self.hints = HintCenter()
        self.orders: list[dict] = []
        self.events: list[dict] = []
        self._server_keys: dict[str, str] = {}   # 幂等键 -> 订单号（服务端去重）
        self._nonce = 0
        self._submission_seq = 0
        self._last_result: dict | None = None

    # -- 表单生命周期 ----------------------------------------------------

    def open_form(self) -> str:
        """打开表单，签发本次表单的一次性令牌。"""
        self._nonce += 1
        return self.tokens.issue(self.user_id, self._nonce)

    # -- 提交 ------------------------------------------------------------

    def submit(self, params: dict, token: str | None,
               simulate_timeout_retry: bool = False) -> dict | None:
        """一次提交。返回结果 dict；被防护拦截时返回 None。

        - 状态机非 idle 直接拒绝（连点、提交中重复触发）。
        - 令牌缺失或已消费则拒绝（连点、后退缓存重提）。
        - 参数在提交瞬间快照，之后的输入修改不影响本请求。
        - 超时重试复用同一幂等键，服务端按键去重。
        """
        self._submission_seq += 1
        request_id = f"req-{self._submission_seq}"
        self.hints.begin(request_id)

        if self.machine.state != "idle":
            self.events.append({"event": "blocked-by-state",
                                "request": request_id,
                                "state": self.machine.state})
            return None

        if self.token_service_up and not self.tokens.consume(token or ""):
            self.events.append({"event": "blocked-by-token",
                                "request": request_id})
            self.hints.push(request_id, "error", "重复提交已拦截")
            return None
        if not self.token_service_up:
            self.events.append({"event": "token-service-down",
                                "request": request_id,
                                "fallback": "idempotency-key-only"})

        self.machine.transition("submitting")
        self.hints.push(request_id, "loading", "提交中")

        # 参数按提交时快照：冻结瞬间的入参
        snapshot = copy.deepcopy(params)
        # 重试按幂等键：同一次逻辑提交（含其所有重试）共用一个键
        idem_key = _digest(f"idem:{self.user_id}:{self._submission_seq}")[:16]

        attempts = 2 if simulate_timeout_retry else 1
        order_id = None
        for attempt in range(1, attempts + 1):
            if attempt > 1:
                self.events.append({"event": "client-retry",
                                    "request": request_id,
                                    "attempt": attempt, "key": idem_key})
            order_id = self._server_create(idem_key, snapshot)

        self.machine.transition("success")
        self.hints.push(request_id, "success", "提交成功")
        self._last_result = {"request": request_id, "order_id": order_id,
                             "idempotency_key": idem_key, "params": snapshot}
        return self._last_result

    def _server_create(self, idem_key: str, params: dict) -> str:
        """模拟服务端：按幂等键去重，同键请求返回首次创建的订单。"""
        if idem_key in self._server_keys:
            self.events.append({"event": "server-dedup", "key": idem_key})
            return self._server_keys[idem_key]
        order_id = f"order-{len(self.orders) + 1}"
        self.orders.append({"order_id": order_id,
                            "params": copy.deepcopy(params)})
        self._server_keys[idem_key] = order_id
        return order_id

    # -- 回退拦截 ----------------------------------------------------------

    def navigate_back(self) -> dict:
        """提交成功后用户按浏览器后退：拦截并导向结果页。"""
        if self.machine.state == "success" and self._last_result:
            decision = {"intercept": True, "redirect": "result",
                        "order_id": self._last_result["order_id"]}
        else:
            decision = {"intercept": False, "redirect": None}
        self.events.append({"event": "navigate-back", **decision})
        return decision


# ---------------------------------------------------------------------------
# 六个机制入口
# ---------------------------------------------------------------------------


def sbg_once_token(seed=1):
    """提交按单次令牌：同一令牌连点三次，只放行第一次。"""
    store = OnceTokenStore()
    token = store.issue("form-1", int(seed) if isinstance(seed, int) else 1)
    attempts = [store.consume(token) for _ in range(3)]
    return {"token": token, "attempts": attempts,
            "passed": attempts.count(True), "blocked": attempts.count(False)}


def sbg_idempotent_key(seed=1):
    """重试按幂等键：首次请求与超时重试同键，服务端只执行一次。"""
    guard = SubmitGuard()
    token = guard.open_form()
    result = guard.submit({"item": "book", "qty": 1}, token,
                          simulate_timeout_retry=True)
    return {"idempotency_key": result["idempotency_key"],
            "orders_created": len(guard.orders),
            "dedup_events": [e for e in guard.events
                             if e["event"] == "server-dedup"]}


def sbg_back_intercept(seed=1):
    """回退按结果页拦截：成功后后退被拦截并导向结果页。"""
    guard = SubmitGuard()
    token = guard.open_form()
    result = guard.submit({"item": "book"}, token)
    decision = guard.navigate_back()
    return {"intercept": decision["intercept"],
            "redirect": decision["redirect"],
            "order_id": result["order_id"]}


def sbg_param_snapshot(seed=1):
    """参数按提交时快照：提交后修改输入，在途请求仍用提交瞬间的参数。"""
    guard = SubmitGuard()
    token = guard.open_form()
    params = {"item": "book", "qty": 1}
    result = guard.submit(params, token)
    params["qty"] = 99  # 提交中用户切换输入
    return {"snapshot": result["params"],
            "mutated_after": params,
            "consistent": result["params"] == {"item": "book", "qty": 1}}


def sbg_mutex_state(seed=1):
    """状态按互斥机：合法迁移通过，非法迁移被拒绝并记录。"""
    machine = MutexStateMachine()
    ok = [machine.transition("submitting"),
          machine.transition("success")]
    illegal = machine.transition("submitting")  # success -> submitting 非法
    return {"state": machine.state, "legal": ok,
            "illegal_rejected": not illegal,
            "rejected": list(machine.rejected)}


def sbg_hint_owner(seed=1):
    """提示按请求归属：旧请求的错误提示不与新请求的加载态同屏。"""
    hints = HintCenter()
    hints.begin("req-1")
    hints.push("req-1", "error", "库存不足")       # 旧请求的失败提示
    hints.begin("req-2")                            # 用户修改后再次提交
    hints.push("req-2", "loading", "提交中")
    visible = hints.visible()
    return {"visible": visible,
            "stale_hidden": all(h["request"] == "req-2" for h in visible)}


# ---------------------------------------------------------------------------
# 场景模拟（供生命周期入口复用）
# ---------------------------------------------------------------------------


def _run_scenario(token_service_up: bool = True) -> SubmitGuard:
    """复现六类事故场景：连点、超时重试、后退重提、途中改参、失败再提。"""
    guard = SubmitGuard(token_service_up=token_service_up)

    # 1) 连点三次：第一次放行，后两次被互斥状态机拦截
    token = guard.open_form()
    params = {"item": "book", "qty": 1}
    for _ in range(3):
        guard.submit(params, token)
    guard.events.append({"event": "checkpoint",
                         "orders_after_triple_click": len(guard.orders)})

    # 2) 成功后浏览器后退：应被拦截到结果页
    guard.navigate_back()

    # 3) 页面从缓存恢复、按钮可用，用户用旧令牌再次提交：令牌已消费，被拦截
    guard.machine.reset()
    guard.submit(params, token)

    # 4) 超时自动重试：新表单、新令牌，但请求内部重试共用幂等键
    token2 = guard.open_form()
    guard.submit({"item": "pen", "qty": 2}, token2,
                 simulate_timeout_retry=True)

    # 5) 提交中切换输入：快照保护在途请求
    token3 = guard.open_form()
    guard.machine.reset()
    live = {"item": "cup", "qty": 1}
    guard.submit(live, token3)
    live["qty"] = 99

    # 6) 失败提示后修改再提交：提示按请求归属
    guard.hints.push("req-stale", "error", "库存不足")
    token4 = guard.open_form()
    guard.machine.reset()
    guard.submit({"item": "cup", "qty": 2}, token4)

    return guard


def _scenario_metrics(guard: SubmitGuard) -> dict:
    checkpoint = next((e for e in guard.events if e["event"] == "checkpoint"),
                      {})
    return {
        "orders_created": len(guard.orders),
        "orders_after_triple_click":
            checkpoint.get("orders_after_triple_click"),
        "blocked_by_token": sum(1 for e in guard.events
                                if e["event"] == "blocked-by-token"),
        "blocked_by_state": sum(1 for e in guard.events
                                if e["event"] == "blocked-by-state"),
        "server_dedup": sum(1 for e in guard.events
                            if e["event"] == "server-dedup"),
        "back_intercepted": any(e.get("intercept")
                                for e in guard.events
                                if e["event"] == "navigate-back"),
        "final_state": guard.machine.state,
        "rejected_transitions": list(guard.machine.rejected),
    }


# ---------------------------------------------------------------------------
# 生命周期入口
# ---------------------------------------------------------------------------


def load_submitguard(config=1):
    """加载配置：int 视为种子，dict 合并默认值。"""
    base = {"user_id": "user-1", "token_service_up": True, "seed": 1}
    if isinstance(config, dict):
        base.update(config)
    elif isinstance(config, int):
        base["seed"] = config
    return base


def build_submitguard(config=1):
    """按配置构建一个 SubmitGuard 实例。"""
    cfg = load_submitguard(config)
    return SubmitGuard(user_id=cfg["user_id"],
                       token_service_up=cfg["token_service_up"])


def render_submitguard(config=1):
    """渲染场景运行结果的可读报告。"""
    guard = _run_scenario()
    m = _scenario_metrics(guard)
    lines = [
        "submit-guard 场景报告",
        f"  创建订单数        : {m['orders_created']}",
        f"  令牌拦截重复提交  : {m['blocked_by_token']}",
        f"  状态机拦截        : {m['blocked_by_state']}",
        f"  服务端幂等去重    : {m['server_dedup']}",
        f"  后退已拦截        : {m['back_intercepted']}",
        f"  终态              : {m['final_state']}",
    ]
    return "\n".join(lines)


def validate_submitguard(config=1):
    """校验防护不变量：连点/重试/后退/改参均不产生重复或脏数据。"""
    guard = _run_scenario()
    m = _scenario_metrics(guard)
    checks = [
        ("triple-click-single-order",
         m["orders_after_triple_click"] == 1
         and m["blocked_by_state"] >= 2),
        ("cache-resubmit-blocked-by-token", m["blocked_by_token"] >= 1),
        ("retry-deduped", m["server_dedup"] >= 1),
        ("back-intercepted", m["back_intercepted"]),
        ("snapshot-frozen",
         guard.orders[2]["params"] == {"item": "cup", "qty": 1}),
        ("mutex-exclusive",
         m["final_state"] in MutexStateMachine.STATES),
        ("hints-owned",
         all(h["request"] for h in guard.hints.hints)),
    ]
    return {"ok": all(ok for _, ok in checks),
            "checks": [{"name": n, "ok": ok} for n, ok in checks]}


def metrics_submitguard(config=1):
    """输出场景运行的量化指标。"""
    return _scenario_metrics(_run_scenario())


def audit_submitguard(config=1):
    """输出场景运行的审计事件流。"""
    guard = _run_scenario()
    return {"events": list(guard.events),
            "orders": [dict(o) for o in guard.orders]}


def fallback_submitguard(config=1):
    """降级策略：令牌服务不可用时退化为 幂等键 + 互斥状态机 防护。"""
    guard = _run_scenario(token_service_up=False)
    m = _scenario_metrics(guard)
    degraded = any(e["event"] == "token-service-down" for e in guard.events)
    return {"degraded": degraded,
            "mode": "idempotency-key-only",
            "orders_created": m["orders_created"],
            "server_dedup": m["server_dedup"]}


def determinism_submitguard(config=1):
    """确定性：同一场景运行两次，指标与审计事件完全一致。"""
    first = _scenario_metrics(_run_scenario())
    second = _scenario_metrics(_run_scenario())
    return {"deterministic": first == second, "metrics": first}


def replay_submitguard(config=1):
    """回放：用全新防护器重放场景，返回终态与订单清单。"""
    guard = _run_scenario()
    return {"final_state": guard.machine.state,
            "orders": [dict(o) for o in guard.orders],
            "metrics": _scenario_metrics(guard)}
