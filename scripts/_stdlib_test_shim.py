"""Stdlib-only test compatibility shim for offline host Python verification.

When third-party C/Rust wheels (`pydantic`, `fastapi`, `starlette`, `httpx`,
`prometheus_client`, `pytest`, `neo4j`) are not installed in the host Python
interpreter, this module provides an in-process stdlib implementation of the
subset used by Agent Black Box packages, services, and unit tests.

IMPORTANT RUNTIME NOTICE:
This module is intended solely for offline/stub environments without third-party
wheels installed. When executed under a real virtualenv with real native dependencies
(e.g., `.venv-release/`), real `fastapi`/`starlette`/`httpx`/`anyio` return real asyncio
futures that are incompatible with `_run_sync`'s naive generator loop, causing an
infinite CPU spin. In any environment where native dependencies are installed,
native `pytest` is the authoritative and required verification path. Do NOT invoke
`scripts/verify_beta_v1_release.py` in native environments.

NOTE: Release validation reports must still explicitly record whether native
third-party wheels and Docker container builds were executed or blocked by
offline host prerequisites.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from enum import Enum
import importlib
import inspect
import json
import os
import re
import sys
import types
from typing import (
     Annotated,
    Any,
    Callable,
    Literal,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)
from urllib.parse import parse_qs, unquote, urlsplit


_UNSET = object()


def _run_sync(coro: Any) -> Any:
    if not inspect.iscoroutine(coro):
        return coro
    try:
        while True:
            coro.send(None)
    except StopIteration as stop:
        return stop.value


class ValidationError(ValueError):
    def __init__(self, message: str = "validation error", errors: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self._errors = errors or [{"msg": message}]

    def errors(self) -> list[dict[str, Any]]:
        return list(self._errors)


def ConfigDict(**kwargs: Any) -> dict[str, Any]:
    return dict(kwargs)


class StringConstraints:
    def __init__(
        self,
        *,
        strip_whitespace: bool = False,
        to_upper: bool = False,
        to_lower: bool = False,
        min_length: int | None = None,
        max_length: int | None = None,
        pattern: str | None = None,
    ) -> None:
        self.strip_whitespace = strip_whitespace
        self.to_upper = to_upper
        self.to_lower = to_lower
        self.min_length = min_length
        self.max_length = max_length
        self.pattern = pattern


class FieldInfo:
    def __init__(
        self,
        default: Any = _UNSET,
        *,
        default_factory: Callable[[], Any] | None = None,
        ge: float | None = None,
        gt: float | None = None,
        le: float | None = None,
        lt: float | None = None,
        min_length: int | None = None,
        max_length: int | None = None,
        pattern: str | None = None,
        alias: str | None = None,
        **extra: Any,
    ) -> None:
        self.default = default
        self.default_factory = default_factory
        self.ge = ge
        self.gt = gt
        self.le = le
        self.lt = lt
        self.min_length = min_length
        self.max_length = max_length
        self.pattern = pattern
        self.alias = alias
        self.extra = extra


def Field(default: Any = _UNSET, **kwargs: Any) -> Any:
    return FieldInfo(default, **kwargs)


def model_validator(*, mode: str = "after") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        setattr(fn, "_pydantic_model_validator_mode", mode)
        return fn

    return decorator


def field_validator(*fields: str, mode: str = "after") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        setattr(fn, "_pydantic_field_validator", (fields, mode))
        return fn

    return decorator


def _coerce_value(
    value: Any,
    annotation: Any,
    *,
    field_info: FieldInfo | None = None,
    strip_whitespace: bool = False,
    field_name: str = "",
) -> Any:
    constraints: list[Any] = []
    origin = get_origin(annotation)

    while origin is Annotated:
        args = get_args(annotation)
        annotation = args[0]
        constraints.extend(args[1:])
        origin = get_origin(annotation)

    if annotation is Any or annotation is object or annotation is inspect.Parameter.empty:
        return value

    if origin is Union or origin is types.UnionType:
        union_args = get_args(annotation)
        if value is None and type(None) in union_args:
            return None
        last_err: Exception | None = None
        for sub_ann in union_args:
            if sub_ann is type(None):
                continue
            try:
                return _coerce_value(
                    value,
                    sub_ann,
                    field_info=field_info,
                    strip_whitespace=strip_whitespace,
                    field_name=field_name,
                )
            except Exception as exc:
                last_err = exc
        raise ValidationError(f"Field '{field_name}' failed union validation: {last_err}")

    if origin is Literal:
        allowed = get_args(annotation)
        if isinstance(value, str) and strip_whitespace:
            value = value.strip()
        if value not in allowed:
            raise ValidationError(f"Field '{field_name}' must be one of {allowed}, got {value!r}")
        return value

    if origin in (list, tuple, set, frozenset):
        if not isinstance(value, (list, tuple, set, frozenset)):
            raise ValidationError(f"Field '{field_name}' expected sequence, got {type(value).__name__}")
        args = get_args(annotation)
        elem_ann = args[0] if args else Any
        coerced_items = [
            _coerce_value(
                item,
                elem_ann,
                strip_whitespace=strip_whitespace,
                field_name=f"{field_name}[]",
            )
            for item in value
        ]
        if field_info is not None:
            if field_info.min_length is not None and len(coerced_items) < field_info.min_length:
                raise ValidationError(f"Field '{field_name}' shorter than min_length={field_info.min_length}")
            if field_info.max_length is not None and len(coerced_items) > field_info.max_length:
                raise ValidationError(f"Field '{field_name}' longer than max_length={field_info.max_length}")
        if origin is tuple:
            return tuple(coerced_items)
        if origin is set:
            return set(coerced_items)
        if origin is frozenset:
            return frozenset(coerced_items)
        return coerced_items

    if origin is dict or annotation is dict:
        if not isinstance(value, dict):
            raise ValidationError(f"Field '{field_name}' expected dict, got {type(value).__name__}")
        args = get_args(annotation)
        if len(args) == 2:
            k_ann, v_ann = args
            return {
                _coerce_value(k, k_ann, strip_whitespace=strip_whitespace, field_name=f"{field_name}.key"): _coerce_value(
                    v, v_ann, strip_whitespace=False, field_name=f"{field_name}.{k}"
                )
                for k, v in value.items()
            }
        return dict(value)

    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if isinstance(value, annotation):
            return value
        if isinstance(value, dict):
            return annotation(**value)
        raise ValidationError(f"Field '{field_name}' expected {annotation.__name__}, got {type(value).__name__}")

    if isinstance(annotation, type) and issubclass(annotation, Enum):
        if isinstance(value, annotation):
            return value
        if isinstance(value, str) and strip_whitespace:
            value = value.strip()
        try:
            return annotation(value)
        except Exception as exc:
            raise ValidationError(f"Field '{field_name}' invalid enum value {value!r} for {annotation.__name__}") from exc

    if annotation is datetime:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            raw = value.strip()
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            try:
                return datetime.fromisoformat(raw)
            except Exception as exc:
                raise ValidationError(f"Field '{field_name}' invalid datetime {value!r}") from exc
        raise ValidationError(f"Field '{field_name}' expected datetime, got {type(value).__name__}")

    if annotation is bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            low = value.strip().lower()
            if low in ("true", "1"):
                return True
            if low in ("false", "0"):
                return False
        raise ValidationError(f"Field '{field_name}' expected bool, got {value!r}")

    if annotation is int:
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise ValidationError(f"Field '{field_name}' expected int, got {value!r}")
        try:
            coerced_int = int(value)
        except Exception as exc:
            raise ValidationError(f"Field '{field_name}' expected int, got {value!r}") from exc
        _check_numeric_bounds(coerced_int, field_info, field_name)
        return coerced_int

    if annotation is float:
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise ValidationError(f"Field '{field_name}' expected float, got {value!r}")
        try:
            coerced_float = float(value)
        except Exception as exc:
            raise ValidationError(f"Field '{field_name}' expected float, got {value!r}") from exc
        _check_numeric_bounds(coerced_float, field_info, field_name)
        return coerced_float

    if annotation is str:
        if not isinstance(value, str):
            raise ValidationError(f"Field '{field_name}' expected str, got {type(value).__name__}")
        s_val = value
        do_strip = strip_whitespace
        min_len = field_info.min_length if field_info else None
        max_len = field_info.max_length if field_info else None
        pattern = field_info.pattern if field_info else None
        for c in constraints:
            if isinstance(c, StringConstraints):
                if c.strip_whitespace:
                    do_strip = True
                if c.min_length is not None:
                    min_len = c.min_length
                if c.max_length is not None:
                    max_len = c.max_length
                if c.pattern is not None:
                    pattern = c.pattern
        if do_strip:
            s_val = s_val.strip()
        if min_len is not None and len(s_val) < min_len:
            raise ValidationError(f"Field '{field_name}' shorter than min_length={min_len}")
        if max_len is not None and len(s_val) > max_len:
            raise ValidationError(f"Field '{field_name}' longer than max_length={max_len}")
        if pattern is not None and not re.search(pattern, s_val):
            raise ValidationError(f"Field '{field_name}' does not match pattern {pattern!r}")
        return s_val

    return value


def _check_numeric_bounds(val: int | float, field_info: FieldInfo | None, field_name: str) -> None:
    if field_info is None:
        return
    if field_info.ge is not None and val < field_info.ge:
        raise ValidationError(f"Field '{field_name}' must be >= {field_info.ge}, got {val}")
    if field_info.gt is not None and val <= field_info.gt:
        raise ValidationError(f"Field '{field_name}' must be > {field_info.gt}, got {val}")
    if field_info.le is not None and val > field_info.le:
        raise ValidationError(f"Field '{field_name}' must be <= {field_info.le}, got {val}")
    if field_info.lt is not None and val >= field_info.lt:
        raise ValidationError(f"Field '{field_name}' must be < {field_info.lt}, got {val}")


def _serialize_value(val: Any, *, mode: str = "python", exclude_none: bool = False) -> Any:
    if isinstance(val, BaseModel):
        return val.model_dump(mode=mode, exclude_none=exclude_none)
    if isinstance(val, Enum):
        return val.value if mode == "json" else val
    if isinstance(val, datetime):
        if mode == "json":
            iso = val.isoformat()
            if iso.endswith("+00:00"):
                return iso[:-6] + "Z"
            return iso
        return val
    if isinstance(val, (list, tuple)):
        items = [_serialize_value(x, mode=mode, exclude_none=exclude_none) for x in val]
        return items if mode == "json" or isinstance(val, list) else tuple(items)
    if isinstance(val, dict):
        return {
            k: _serialize_value(v, mode=mode, exclude_none=exclude_none)
            for k, v in val.items()
            if not (exclude_none and v is None)
        }
    return val


class BaseModel:
    model_config: dict[str, Any] = {}

    @classmethod
    def _collect_field_specs(cls) -> tuple[dict[str, Any], dict[str, FieldInfo]]:
        hints: dict[str, Any] = {}
        field_infos: dict[str, FieldInfo] = {}
        for base in reversed(cls.__mro__):
            if base is object or base is BaseModel:
                continue
            mod = sys.modules.get(base.__module__)
            globalns = dict(vars(mod)) if mod else {}
            globalns.setdefault(base.__name__, base)
            globalns.setdefault(cls.__name__, cls)
            raw_anns = getattr(base, "__annotations__", {}) or {}
            for name, raw_ann in raw_anns.items():
                if name.startswith("_") or name == "model_config":
                    continue
                if isinstance(raw_ann, str):
                    try:
                        ann = eval(raw_ann, globalns)
                    except Exception:
                        ann = raw_ann
                else:
                    ann = raw_ann
                hints[name] = ann
            for name, attr_val in vars(base).items():
                if name.startswith("_") or name == "model_config":
                    continue
                if isinstance(attr_val, FieldInfo):
                    field_infos[name] = attr_val
                elif name in hints and not callable(attr_val):
                    field_infos[name] = FieldInfo(default=attr_val)
        return hints, field_infos

    @classmethod
    def _collect_config(cls) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for base in reversed(cls.__mro__):
            cfg = getattr(base, "model_config", None)
            if isinstance(cfg, dict):
                merged.update(cfg)
        return merged

    def __init__(self, **data: Any) -> None:
        cfg = self._collect_config()
        hints, field_infos = self._collect_field_specs()
        strip_ws = bool(cfg.get("str_strip_whitespace", False))
        extra_mode = cfg.get("extra", "ignore")

        for base in reversed(self.__class__.__mro__):
            for attr_val in vars(base).values():
                if getattr(attr_val, "_pydantic_model_validator_mode", None) == "before":
                    try:
                        res = attr_val(self.__class__, data)
                        if isinstance(res, dict):
                            data = res
                    except ValidationError:
                        raise
                    except Exception as exc:
                        raise ValidationError(str(exc)) from exc

        unknown_keys = set(data.keys()) - set(hints.keys())
        if unknown_keys and extra_mode == "forbid":
            raise ValidationError(f"Extra inputs are not permitted: {sorted(unknown_keys)}")

        values: dict[str, Any] = {}
        for name, ann in hints.items():
            f_info = field_infos.get(name)
            if name in data:
                raw_val = data[name]
            elif f_info is not None and f_info.default is not _UNSET:
                raw_val = f_info.default
            elif f_info is not None and f_info.default_factory is not None:
                raw_val = f_info.default_factory()
            else:
                raise ValidationError(f"Field '{name}' is required")

            coerced = _coerce_value(
                raw_val,
                ann,
                field_info=f_info,
                strip_whitespace=strip_ws,
                field_name=name,
            )
            values[name] = coerced
            object.__setattr__(self, name, coerced)

        object.__setattr__(self, "__dict__", {**self.__dict__, **values})

        for base in reversed(self.__class__.__mro__):
            for attr_val in vars(base).values():
                if getattr(attr_val, "_pydantic_model_validator_mode", None) == "after":
                    try:
                        attr_val(self)
                    except ValidationError:
                        raise
                    except Exception as exc:
                        raise ValidationError(str(exc)) from exc

    def model_dump(self, *, mode: str = "python", exclude_none: bool = False) -> dict[str, Any]:
        hints, _ = self._collect_field_specs()
        out: dict[str, Any] = {}
        for name in hints:
            val = getattr(self, name, None)
            if exclude_none and val is None:
                continue
            out[name] = _serialize_value(val, mode=mode, exclude_none=exclude_none)
        return out

    def model_dump_json(self, *, exclude_none: bool = False) -> str:
        return json.dumps(self.model_dump(mode="json", exclude_none=exclude_none))

    @classmethod
    def model_validate(cls, obj: Any) -> Any:
        if isinstance(obj, cls):
            return obj
        if isinstance(obj, dict):
            return cls(**obj)
        raise ValidationError(f"Cannot validate {type(obj).__name__} as {cls.__name__}")

    @classmethod
    def model_validate_json(cls, raw: str | bytes) -> Any:
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise ValidationError(f"Invalid JSON: {exc}") from exc
        return cls.model_validate(parsed)

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False) -> Any:
        dumped = self.model_dump(mode="python")
        if update:
            dumped.update(update)
        return self.__class__(**dumped)

    def __eq__(self, other: object) -> bool:
        if type(self) is not type(other):
            return False
        return self.model_dump(mode="python") == other.model_dump(mode="python")

    def __repr__(self) -> str:
        fields_str = ", ".join(f"{k}={v!r}" for k, v in self.model_dump(mode="python").items())
        return f"{self.__class__.__name__}({fields_str})"


# --- Starlette / FastAPI shim ---


class Headers:
    def __init__(self, headers: dict[str, str] | None = None) -> None:
        self._raw: dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                self._raw[str(k).lower()] = str(v)

    def get(self, key: str, default: Any = None) -> Any:
        return self._raw.get(key.lower(), default)

    def __getitem__(self, key: str) -> str:
        return self._raw[key.lower()]

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key.lower() in self._raw

    def items(self):
        return self._raw.items()


class URL:
    def __init__(self, url: str) -> None:
        parsed = urlsplit(url)
        self.path = parsed.path or "/"
        self.query = parsed.query or ""


class Address:
    def __init__(self, host: str = "127.0.0.1", port: int = 50000) -> None:
        self.host = host
        self.port = port


class Request:
    def __init__(
        self,
        method: str = "GET",
        url: str = "/",
        *,
        headers: dict[str, str] | None = None,
        body_bytes: bytes = b"",
        client: tuple[str, int] | None = ("127.0.0.1", 50000),
        scope_extra: dict[str, Any] | None = None,
    ) -> None:
        self.method = method.upper()
        self.url = URL(url)
        self.headers = Headers(headers)
        self._body_bytes = body_bytes
        self.client = Address(client[0], client[1]) if client else None
        self.scope: dict[str, Any] = {"type": "http", "method": self.method, "path": self.url.path}
        if scope_extra:
            self.scope.update(scope_extra)
        self.query_params: dict[str, str] = {
            k: v[-1] for k, v in parse_qs(self.url.query, keep_blank_values=True).items()
        }

    async def body(self) -> bytes:
        return self._body_bytes

    async def json(self) -> Any:
        return json.loads(self._body_bytes.decode("utf-8"))


class Response:
    def __init__(
        self,
        content: Any = b"",
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        media_type: str | None = None,
    ) -> None:
        self.status_code = int(status_code)
        self.headers: dict[str, str] = dict(headers or {})
        self.media_type = media_type
        if isinstance(content, bytes):
            self.body = content
        elif isinstance(content, str):
            self.body = content.encode("utf-8")
        else:
            self.body = json.dumps(_serialize_value(content, mode="json")).encode("utf-8")


class JSONResponse(Response):
    def __init__(
        self,
        content: Any = None,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        media_type: str = "application/json",
    ) -> None:
        serialized = _serialize_value(content, mode="json")
        body = json.dumps(serialized).encode("utf-8")
        super().__init__(content=body, status_code=status_code, headers=headers, media_type=media_type)


class BaseHTTPMiddleware:
    def __init__(self, app: Any, **kwargs: Any) -> None:
        self.app = app
        for k, v in kwargs.items():
            setattr(self, k, v)

    async def dispatch(self, request: Request, call_next: Callable[[Request], Any]) -> Response:
        return await call_next(request)


class HTTPException(Exception):
    def __init__(self, status_code: int, detail: Any = None, headers: dict[str, str] | None = None) -> None:
        super().__init__(str(detail))
        self.status_code = int(status_code)
        self.detail = detail
        self.headers = headers


class BackgroundTasks:
    def __init__(self) -> None:
        self._tasks: list[tuple[Callable[..., Any], tuple[Any, ...], dict[str, Any]]] = []

    def add_task(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        self._tasks.append((func, args, kwargs))

    async def run_all(self) -> None:
        for func, args, kwargs in self._tasks:
            res = func(*args, **kwargs)
            if inspect.isawaitable(res):
                await res


class _DependsMarker:
    def __init__(self, dependency: Callable[..., Any] | None = None) -> None:
        self.dependency = dependency


def Depends(dependency: Callable[..., Any] | None = None) -> Any:
    return _DependsMarker(dependency)


class _ParamMarker:
    def __init__(self, kind: str, default: Any = _UNSET, *, alias: str | None = None, **extra: Any) -> None:
        self.kind = kind
        self.default = default
        self.alias = alias
        self.extra = extra


def Header(default: Any = _UNSET, *, alias: str | None = None, **extra: Any) -> Any:
    return _ParamMarker("header", default, alias=alias, **extra)


def Body(default: Any = _UNSET, **extra: Any) -> Any:
    return _ParamMarker("body", default, **extra)


def Query(default: Any = _UNSET, *, alias: str | None = None, **extra: Any) -> Any:
    return _ParamMarker("query", default, alias=alias, **extra)


class _StatusModule:
    HTTP_200_OK = 200
    HTTP_201_CREATED = 201
    HTTP_202_ACCEPTED = 202
    HTTP_204_NO_CONTENT = 204
    HTTP_400_BAD_REQUEST = 400
    HTTP_401_UNAUTHORIZED = 401
    HTTP_403_FORBIDDEN = 403
    HTTP_404_NOT_FOUND = 404
    HTTP_409_CONFLICT = 409
    HTTP_413_REQUEST_ENTITY_TOO_LARGE = 413
    HTTP_422_UNPROCESSABLE_ENTITY = 422
    HTTP_429_TOO_MANY_REQUESTS = 429
    HTTP_500_INTERNAL_SERVER_ERROR = 500
    HTTP_502_BAD_GATEWAY = 502
    HTTP_503_SERVICE_UNAVAILABLE = 503


class _Route:
    def __init__(
        self,
        method: str,
        path: str,
        endpoint: Callable[..., Any],
        *,
        status_code: int = 200,
        response_model: Any = None,
    ) -> None:
        self.method = method.upper()
        self.path = path
        self.endpoint = endpoint
        self.status_code = status_code
        self.response_model = response_model
        param_names: list[str] = []
        regex_parts: list[str] = ["^"]
        for segment in path.strip("/").split("/"):
            if not segment:
                continue
            regex_parts.append("/")
            if segment.startswith("{") and segment.endswith("}"):
                p_name = segment[1:-1]
                param_names.append(p_name)
                regex_parts.append(f"(?P<{p_name}>[^/]+)")
            else:
                regex_parts.append(re.escape(segment))
        if path == "/":
            regex_parts.append("/")
        regex_parts.append("$")
        self.param_names = param_names
        self._regex = re.compile("".join(regex_parts))

    def match(self, method: str, path: str) -> dict[str, str] | None:
        if self.method != method.upper():
            return None
        m = self._regex.match(path)
        if not m:
            return None
        return {k: unquote(v) for k, v in m.groupdict().items()}


class FastAPI:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.routes: list[_Route] = []
        self.dependency_overrides: dict[Callable[..., Any], Callable[..., Any]] = {}
        self._http_middlewares: list[Callable[..., Any]] = []
        self._class_middlewares: list[tuple[type, dict[str, Any]]] = []

    def add_middleware(self, middleware_cls: type, **kwargs: Any) -> None:
        self._class_middlewares.append((middleware_cls, kwargs))

    def middleware(self, middleware_type: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            if middleware_type == "http":
                self._http_middlewares.append(fn)
            return fn

        return decorator

    def _add_route(self, method: str, path: str, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        status_code = kwargs.get("status_code", 200)
        response_model = kwargs.get("response_model")

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.routes.append(
                _Route(method, path, fn, status_code=status_code, response_model=response_model)
            )
            return fn

        return decorator

    def get(self, path: str, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        return self._add_route("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        return self._add_route("POST", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        return self._add_route("DELETE", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        return self._add_route("PUT", path, **kwargs)


class TestClientResponse:
    def __init__(self, status_code: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status_code = int(status_code)
        self.content = body
        self.headers = Headers(headers)

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class TestClient:
    __test__ = False

    def __init__(
        self,
        app: FastAPI,
        *,
        headers: dict[str, str] | None = None,
        client: tuple[str, int] | None = ("127.0.0.1", 50000),
    ) -> None:
        self.app = app
        self.default_headers: dict[str, str] = dict(headers or {})
        self.client_addr = client

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = _UNSET,
        content: bytes | str | None = None,
        params: dict[str, Any] | None = None,
    ) -> TestClientResponse:
        merged_headers = dict(self.default_headers)
        if headers:
            merged_headers.update(headers)

        if params:
            query_str = "&".join(f"{k}={v}" for k, v in params.items() if v is not None)
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{query_str}"

        body_bytes = b""
        if json_body is not _UNSET:
            body_bytes = json.dumps(_serialize_value(json_body, mode="json")).encode("utf-8")
            if not any(k.lower() == "content-length" for k in merged_headers):
                merged_headers["content-length"] = str(len(body_bytes))
            if not any(k.lower() == "content-type" for k in merged_headers):
                merged_headers["content-type"] = "application/json"
        elif content is not None:
            body_bytes = content.encode("utf-8") if isinstance(content, str) else content
            if not any(k.lower() == "content-length" for k in merged_headers):
                merged_headers["content-length"] = str(len(body_bytes))

        matched_route: _Route | None = None
        path_params: dict[str, str] = {}
        parsed_path = urlsplit(url).path or "/"
        for route in self.app.routes:
            matched = route.match(method, parsed_path)
            if matched is not None:
                matched_route = route
                path_params = matched
                break

        req = Request(
            method=method,
            url=url,
            headers=merged_headers,
            body_bytes=body_bytes,
            client=self.client_addr,
            scope_extra={"route": matched_route} if matched_route else {},
        )

        async def _dispatch_endpoint(r: Request) -> Response:
            if matched_route is None:
                return JSONResponse(status_code=404, content={"detail": "Not Found"})
            bg_tasks = BackgroundTasks()
            try:
                kwargs = await self._resolve_kwargs(matched_route.endpoint, r, path_params, bg_tasks)
                result = matched_route.endpoint(**kwargs)
                if inspect.isawaitable(result):
                    result = await result
                await bg_tasks.run_all()
                if isinstance(result, Response):
                    return result
                return JSONResponse(status_code=matched_route.status_code, content=result)
            except HTTPException as exc:
                return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)
            except ValidationError as exc:
                return JSONResponse(status_code=422, content={"detail": exc.errors()})

        chain = _dispatch_endpoint

        for http_mw in reversed(self.app._http_middlewares):
            prev_next = chain

            async def _wrap_http(r: Request, _mw=http_mw, _next=prev_next) -> Response:
                return await _mw(r, _next)

            chain = _wrap_http

        for mw_cls, mw_kwargs in reversed(self.app._class_middlewares):
            prev_next = chain
            mw_instance = mw_cls(self.app, **mw_kwargs)

            async def _wrap_cls(r: Request, _inst=mw_instance, _next=prev_next) -> Response:
                return await _inst.dispatch(r, _next)

            chain = _wrap_cls

        resp = _run_sync(chain(req))
        return TestClientResponse(resp.status_code, resp.body, resp.headers)

    async def _resolve_kwargs(
        self,
        fn: Callable[..., Any],
        request: Request,
        path_params: dict[str, str],
        bg_tasks: BackgroundTasks,
    ) -> dict[str, Any]:
        sig = inspect.signature(fn)
        globalns = getattr(fn, "__globals__", None) or (
            vars(sys.modules[fn.__module__]) if fn.__module__ in sys.modules else {}
        )
        hints: dict[str, Any] = {}
        for p_name, p_obj in sig.parameters.items():
            raw_ann = p_obj.annotation
            if isinstance(raw_ann, str):
                try:
                    hints[p_name] = eval(raw_ann, globalns)
                except Exception:
                    hints[p_name] = raw_ann
            else:
                hints[p_name] = raw_ann

        resolved: dict[str, Any] = {}
        parsed_json: Any = _UNSET

        # Pass 1: Resolve Depends(...) first (matching FastAPI auth/dependency order)
        for name, param in sig.parameters.items():
            ann = hints.get(name, param.annotation)
            default = param.default
            if isinstance(default, _DependsMarker):
                dep_fn = default.dependency or ann
                override_fn = self.app.dependency_overrides.get(dep_fn, dep_fn)
                dep_kwargs = await self._resolve_kwargs(override_fn, request, path_params, bg_tasks)
                dep_val = override_fn(**dep_kwargs)
                if inspect.isawaitable(dep_val):
                    dep_val = await dep_val
                resolved[name] = dep_val

        # Pass 2: Resolve remaining request/header/query/path/body parameters
        for name, param in sig.parameters.items():
            if name in resolved:
                continue
            ann = hints.get(name, param.annotation)
            default = param.default

            if ann is Request or name == "request":
                resolved[name] = request
                continue

            if ann is BackgroundTasks or isinstance(default, BackgroundTasks):
                resolved[name] = bg_tasks
                continue

            if isinstance(default, _ParamMarker):
                if default.kind == "header":
                    hdr_name = default.alias or name.replace("_", "-")
                    val = request.headers.get(hdr_name)
                    if val is None:
                        val = None if default.default is _UNSET else default.default
                    resolved[name] = val
                    continue
                if default.kind == "query":
                    q_name = default.alias or name
                    if q_name in request.query_params:
                        raw_q = request.query_params[q_name]
                        resolved[name] = _coerce_value(raw_q, ann, field_name=name)
                    elif default.default is not _UNSET:
                        resolved[name] = default.default
                    else:
                        raise ValidationError(f"Missing required query parameter '{q_name}'")
                    continue
                if default.kind == "body":
                    if parsed_json is _UNSET:
                        try:
                            parsed_json = await request.json()
                        except Exception as exc:
                            raise ValidationError(f"Invalid JSON body: {exc}") from exc
                    resolved[name] = _coerce_value(parsed_json, ann, field_name=name)
                    continue

            if name in path_params:
                resolved[name] = _coerce_value(path_params[name], ann, field_name=name)
                continue

            if name in request.query_params:
                resolved[name] = _coerce_value(request.query_params[name], ann, field_name=name)
                continue

            origin = get_origin(ann)
            is_model = isinstance(ann, type) and issubclass(ann, BaseModel)
            if is_model or origin in (dict, list) or ann in (dict, list):
                if parsed_json is _UNSET:
                    try:
                        parsed_json = await request.json()
                    except Exception as exc:
                        raise ValidationError(f"Invalid JSON body: {exc}") from exc
                resolved[name] = _coerce_value(parsed_json, ann, field_name=name)
                continue

            if default is not inspect.Parameter.empty:
                resolved[name] = default
            else:
                raise ValidationError(f"Missing required parameter '{name}'")

        return resolved

    def get(self, url: str, **kwargs: Any) -> TestClientResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, *, json: Any = _UNSET, **kwargs: Any) -> TestClientResponse:
        return self.request("POST", url, json_body=json, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> TestClientResponse:
        return self.request("DELETE", url, **kwargs)

    def put(self, url: str, *, json: Any = _UNSET, **kwargs: Any) -> TestClientResponse:
        return self.request("PUT", url, json_body=json, **kwargs)


# --- Prometheus shim ---

CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"


class CollectorRegistry:
    def __init__(self) -> None:
        self.metrics: list[Any] = []


class _MetricChild:
    def __init__(self) -> None:
        self.value = 0.0

    def inc(self, amount: float = 1.0) -> None:
        self.value += amount

    def dec(self, amount: float = 1.0) -> None:
        self.value -= amount

    def set(self, value: float) -> None:
        self.value = value

    def observe(self, value: float) -> None:
        self.value += value


class _Metric:
    def __init__(self, name: str, documentation: str, labelnames: tuple[str, ...] = (), registry: CollectorRegistry | None = None, **kwargs: Any) -> None:
        self.name = name
        self.documentation = documentation
        self.labelnames = tuple(labelnames)
        self.samples: dict[tuple[str, ...], _MetricChild] = {}
        if registry is not None:
            registry.metrics.append(self)

    def labels(self, **kwargs: Any) -> _MetricChild:
        key = tuple(str(kwargs.get(k, "")) for k in self.labelnames)
        if key not in self.samples:
            self.samples[key] = _MetricChild()
        return self.samples[key]


def generate_latest(registry: CollectorRegistry) -> bytes:
    lines: list[str] = []
    for m in registry.metrics:
        lines.append(f"# HELP {m.name} {m.documentation}")
        for key, child in m.samples.items():
            label_pairs = ",".join(f'{k}="{v}"' for k, v in zip(m.labelnames, key))
            lines.append(f"{m.name}{{{label_pairs}}} {child.value}")
    return ("\n".join(lines) + "\n").encode("utf-8")


# --- httpx shim ---


class HTTPError(Exception):
    pass


class RequestError(HTTPError):
    pass


class HTTPStatusError(HTTPError):
    def __init__(self, message: str, *, request: Any = None, response: Any = None) -> None:
        super().__init__(message)
        self.request = request
        self.response = response


class AsyncClient:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    async def __aenter__(self) -> "AsyncClient":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        return None


# --- pytest shim ---


class _RaisesContext:
    def __init__(self, expected_exc: type[BaseException] | tuple[type[BaseException], ...], match: str | None = None) -> None:
        self.expected_exc = expected_exc
        self.match = match
        self.value: BaseException | None = None

    def __enter__(self) -> "_RaisesContext":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        if exc_type is None:
            raise AssertionError(f"DID NOT RAISE {self.expected_exc}")
        if not issubclass(exc_type, self.expected_exc):
            return False
        self.value = exc_val
        if self.match and not re.search(self.match, str(exc_val)):
            raise AssertionError(f"Exception {exc_val!r} did not match {self.match!r}")
        return True


class _Approx:
    def __init__(self, expected: float, rel: float = 1e-6, abs_tol: float = 1e-12) -> None:
        self.expected = expected
        self.rel = rel
        self.abs_tol = abs_tol

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, (int, float)):
            return False
        tol = max(self.abs_tol, abs(self.expected) * self.rel)
        return abs(float(other) - float(self.expected)) <= tol


class MonkeyPatch:
    def __init__(self) -> None:
        self._env_backups: list[tuple[str, str | None]] = []
        self._attr_backups: list[tuple[Any, str, Any, bool]] = []

    def setenv(self, name: str, value: str) -> None:
        self._env_backups.append((name, os.environ.get(name)))
        os.environ[name] = str(value)

    def delenv(self, name: str, raising: bool = True) -> None:
        self._env_backups.append((name, os.environ.get(name)))
        if name in os.environ:
            del os.environ[name]
        elif raising:
            raise KeyError(name)

    def setattr(self, target: Any, name: Any, value: Any = _UNSET, raising: bool = True) -> None:
        if value is _UNSET and isinstance(target, str):
            mod_path, _, attr_name = target.rpartition(".")
            target_obj = importlib.import_module(mod_path)
            actual_value = name
            name = attr_name
        else:
            target_obj = target
            actual_value = value

        existed = hasattr(target_obj, name)
        if not existed and raising:
            raise AttributeError(f"{target_obj!r} has no attribute {name!r}")
        old_val = getattr(target_obj, name, None)
        self._attr_backups.append((target_obj, name, old_val, existed))
        setattr(target_obj, name, actual_value)

    def undo(self) -> None:
        for target_obj, name, old_val, existed in reversed(self._attr_backups):
            if existed:
                setattr(target_obj, name, old_val)
            else:
                delattr(target_obj, name)
        self._attr_backups.clear()
        for name, old_env in reversed(self._env_backups):
            if old_env is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old_env
        self._env_backups.clear()


def install_shims_if_needed() -> dict[str, str]:
    """Install in-memory stdlib shims for any missing third-party libraries."""
    status_map: dict[str, str] = {}

    # 1. pydantic
    try:
        import pydantic  # noqa: F401
        status_map["pydantic"] = "native"
    except ImportError:
        mod = types.ModuleType("pydantic")
        mod.BaseModel = BaseModel  # type: ignore[attr-defined]
        mod.ConfigDict = ConfigDict  # type: ignore[attr-defined]
        mod.Field = Field  # type: ignore[attr-defined]
        mod.StringConstraints = StringConstraints  # type: ignore[attr-defined]
        mod.ValidationError = ValidationError  # type: ignore[attr-defined]
        mod.model_validator = model_validator  # type: ignore[attr-defined]
        mod.field_validator = field_validator  # type: ignore[attr-defined]
        sys.modules["pydantic"] = mod
        status_map["pydantic"] = "stdlib_shim"

    # 2. starlette
    try:
        import starlette  # noqa: F401
        status_map["starlette"] = "native"
    except ImportError:
        st_mod = types.ModuleType("starlette")
        st_mw = types.ModuleType("starlette.middleware")
        st_mw_base = types.ModuleType("starlette.middleware.base")
        st_mw_base.BaseHTTPMiddleware = BaseHTTPMiddleware  # type: ignore[attr-defined]
        st_req = types.ModuleType("starlette.requests")
        st_req.Request = Request  # type: ignore[attr-defined]
        st_resp = types.ModuleType("starlette.responses")
        st_resp.Response = Response  # type: ignore[attr-defined]
        st_resp.JSONResponse = JSONResponse  # type: ignore[attr-defined]
        sys.modules["starlette"] = st_mod
        sys.modules["starlette.middleware"] = st_mw
        sys.modules["starlette.middleware.base"] = st_mw_base
        sys.modules["starlette.requests"] = st_req
        sys.modules["starlette.responses"] = st_resp
        status_map["starlette"] = "stdlib_shim"

    # 3. fastapi
    try:
        import fastapi  # noqa: F401
        status_map["fastapi"] = "native"
    except ImportError:
        fa_mod = types.ModuleType("fastapi")
        fa_mod.FastAPI = FastAPI  # type: ignore[attr-defined]
        fa_mod.Request = Request  # type: ignore[attr-defined]
        fa_mod.Response = Response  # type: ignore[attr-defined]
        fa_mod.Depends = Depends  # type: ignore[attr-defined]
        fa_mod.Header = Header  # type: ignore[attr-defined]
        fa_mod.Body = Body  # type: ignore[attr-defined]
        fa_mod.Query = Query  # type: ignore[attr-defined]
        fa_mod.BackgroundTasks = BackgroundTasks  # type: ignore[attr-defined]
        fa_mod.HTTPException = HTTPException  # type: ignore[attr-defined]
        fa_mod.status = _StatusModule  # type: ignore[attr-defined]
        fa_resp = types.ModuleType("fastapi.responses")
        fa_resp.JSONResponse = JSONResponse  # type: ignore[attr-defined]
        fa_resp.Response = Response  # type: ignore[attr-defined]
        fa_tc = types.ModuleType("fastapi.testclient")
        fa_tc.TestClient = TestClient  # type: ignore[attr-defined]
        sys.modules["fastapi"] = fa_mod
        sys.modules["fastapi.responses"] = fa_resp
        sys.modules["fastapi.testclient"] = fa_tc
        status_map["fastapi"] = "stdlib_shim"

    # 4. prometheus_client
    try:
        import prometheus_client  # noqa: F401
        status_map["prometheus_client"] = "native"
    except ImportError:
        pr_mod = types.ModuleType("prometheus_client")
        pr_mod.CONTENT_TYPE_LATEST = CONTENT_TYPE_LATEST  # type: ignore[attr-defined]
        pr_mod.CollectorRegistry = CollectorRegistry  # type: ignore[attr-defined]
        pr_mod.Counter = _Metric  # type: ignore[attr-defined]
        pr_mod.Gauge = _Metric  # type: ignore[attr-defined]
        pr_mod.Histogram = _Metric  # type: ignore[attr-defined]
        pr_mod.generate_latest = generate_latest  # type: ignore[attr-defined]
        sys.modules["prometheus_client"] = pr_mod
        status_map["prometheus_client"] = "stdlib_shim"

    # 5. httpx
    try:
        import httpx  # noqa: F401
        status_map["httpx"] = "native"
    except ImportError:
        hx_mod = types.ModuleType("httpx")
        hx_mod.HTTPError = HTTPError  # type: ignore[attr-defined]
        hx_mod.RequestError = RequestError  # type: ignore[attr-defined]
        hx_mod.HTTPStatusError = HTTPStatusError  # type: ignore[attr-defined]
        hx_mod.AsyncClient = AsyncClient  # type: ignore[attr-defined]
        hx_mod.Response = Response  # type: ignore[attr-defined]
        sys.modules["httpx"] = hx_mod
        status_map["httpx"] = "stdlib_shim"

    # 6. pytest
    try:
        import pytest  # noqa: F401
        status_map["pytest"] = "native"
    except ImportError:
        pt_mod = types.ModuleType("pytest")
        pt_mod.raises = lambda exc, match=None: _RaisesContext(exc, match=match)  # type: ignore[attr-defined]
        pt_mod.approx = lambda val, rel=1e-6, abs=1e-12: _Approx(val, rel=rel, abs_tol=abs)  # type: ignore[attr-defined]
        pt_mod.MonkeyPatch = MonkeyPatch  # type: ignore[attr-defined]
        pt_mod.fixture = lambda *a, **kw: (a[0] if a and callable(a[0]) else (lambda fn: fn))  # type: ignore[attr-defined]
        sys.modules["pytest"] = pt_mod
        status_map["pytest"] = "stdlib_shim"

    return status_map
