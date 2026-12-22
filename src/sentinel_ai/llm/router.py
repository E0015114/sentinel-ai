"""Model-agnostic LangChain LLM router with structured outputs, retries, and fallback."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import LLMProvider, Settings
from sentinel_ai.domain.exceptions import LLMBudgetExceededError, LLMProviderUnavailableError
from sentinel_ai.domain.schemas.investigation import BudgetUsage
from sentinel_ai.llm.budget import BudgetTracker

logger = get_logger(__name__)

ModelTier = Literal["fast", "reasoning"]
TModel = TypeVar("TModel", bound=BaseModel)
ModelFactory = Callable[[LLMProvider, str], BaseChatModel]

_MAX_ATTEMPTS_PER_PROVIDER = 2
_BASE_RETRY_DELAY_SEC = 0.5


@dataclass(frozen=True)
class StructuredCallResult[TModel: BaseModel]:
    """Outcome of a single structured LLM invocation.

    `usage_delta` strictly represents the incremental consumption of THIS call only.
    """

    parsed: TModel
    usage_delta: BudgetUsage
    provider: str
    model: str
    used_fallback: bool = False


@runtime_checkable
class StructuredLLMRunner(Protocol):
    """Protocol decoupling LangGraph nodes from concrete LLM provider SDKs."""

    async def invoke_structured(
        self,
        *,
        tier: ModelTier,
        schema: type[TModel],
        system_prompt: str,
        user_prompt: str,
        stage: str,
        budget_tracker: BudgetTracker | None = None,
    ) -> StructuredCallResult[TModel]:
        """Invoke a configured model tier and return a validated Pydantic output + delta usage."""
        ...


def _estimate_tokens(text: str) -> int:
    """Conservative fallback token estimator when a provider omits usage_metadata."""
    if not text:
        return 0
    return max(1, len(text) // 4)


def _extract_token_usage(
    raw_message: Any,
    *,
    prompt_fallback_text: str,
    parsed_output: BaseModel,
) -> tuple[int, int]:
    """Extract (prompt_tokens, completion_tokens) from a LangChain AIMessage."""
    usage_meta = getattr(raw_message, "usage_metadata", None)
    if isinstance(usage_meta, dict):
        prompt_tokens = int(usage_meta.get("input_tokens") or usage_meta.get("prompt_tokens") or 0)
        completion_tokens = int(
            usage_meta.get("output_tokens") or usage_meta.get("completion_tokens") or 0
        )
        if prompt_tokens > 0 or completion_tokens > 0:
            return prompt_tokens, completion_tokens

    response_meta = getattr(raw_message, "response_metadata", None)
    if isinstance(response_meta, dict):
        token_usage = response_meta.get("token_usage") or response_meta.get("usage")
        if isinstance(token_usage, dict):
            prompt_tokens = int(
                token_usage.get("prompt_tokens") or token_usage.get("input_tokens") or 0
            )
            completion_tokens = int(
                token_usage.get("completion_tokens") or token_usage.get("output_tokens") or 0
            )
            if prompt_tokens > 0 or completion_tokens > 0:
                return prompt_tokens, completion_tokens

    return (
        _estimate_tokens(prompt_fallback_text),
        _estimate_tokens(parsed_output.model_dump_json()),
    )


def _build_default_chat_model(
    settings: Settings,
    provider: LLMProvider,
    model_name: str,
) -> BaseChatModel:
    """Instantiate a LangChain BaseChatModel for the configured provider and model."""
    timeout = float(settings.sentinel_node_timeout_sec)

    if provider == "gemini":
        if settings.gemini_api_key is None:
            raise LLMProviderUnavailableError(
                "GEMINI_API_KEY is not configured for provider 'gemini'.",
                details={"provider": provider, "model": model_name},
            )
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=model_name,
            google_api_key=settings.gemini_api_key.get_secret_value(),
            temperature=0.0,
            timeout=timeout,
            max_retries=0,
        )

    if provider == "openai":
        if settings.openai_api_key is None:
            raise LLMProviderUnavailableError(
                "OPENAI_API_KEY is not configured for provider 'openai'.",
                details={"provider": provider, "model": model_name},
            )
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(
            model=model_name,
            api_key=settings.openai_api_key,
            temperature=0.0,
            timeout=timeout,
            max_retries=0,
        )

    if provider == "anthropic":
        if settings.anthropic_api_key is None:
            raise LLMProviderUnavailableError(
                "ANTHROPIC_API_KEY is not configured for provider 'anthropic'.",
                details={"provider": provider, "model": model_name},
            )
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(
            model_name=model_name,
            api_key=settings.anthropic_api_key,
            temperature=0.0,
            timeout=timeout,
            max_retries=0,
            stop=None,
        )

    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return ChatOllama(
            model=model_name,
            base_url=settings.sentinel_ollama_base_url,
            temperature=0.0,
        )

    raise LLMProviderUnavailableError(
        f"Unsupported LLM provider: {provider}",
        details={"provider": provider},
    )


class LLMRouter:
    """Environment-driven, model-agnostic structured LLM router with bounded retries & failover."""

    def __init__(
        self,
        settings: Settings,
        *,
        model_factory: ModelFactory | None = None,
        max_attempts: int = _MAX_ATTEMPTS_PER_PROVIDER,
        retry_base_delay_sec: float = _BASE_RETRY_DELAY_SEC,
    ) -> None:
        self._settings = settings
        self._model_factory: ModelFactory = (
            model_factory
            if model_factory is not None
            else lambda prov, mdl: _build_default_chat_model(settings, prov, mdl)
        )
        self._max_attempts = max(1, min(max_attempts, 3))
        self._retry_base_delay_sec = max(0.0, retry_base_delay_sec)
        self._model_cache: dict[tuple[LLMProvider, str], BaseChatModel] = {}

    def resolve_targets(self, tier: ModelTier) -> list[tuple[LLMProvider, str, bool]]:
        """Return ordered (provider, model_name, is_fallback) candidates for a tier."""
        primary_model = (
            self._settings.sentinel_fast_model
            if tier == "fast"
            else self._settings.sentinel_reasoning_model
        )
        targets: list[tuple[LLMProvider, str, bool]] = [
            (self._settings.sentinel_llm_provider, primary_model, False)
        ]
        if (
            self._settings.sentinel_fallback_provider is not None
            and self._settings.sentinel_fallback_model is not None
        ):
            fallback_target = (
                self._settings.sentinel_fallback_provider,
                self._settings.sentinel_fallback_model,
                True,
            )
            if (fallback_target[0], fallback_target[1]) != (
                self._settings.sentinel_llm_provider,
                primary_model,
            ):
                targets.append(fallback_target)
        return targets

    def _get_model(self, provider: LLMProvider, model_name: str) -> BaseChatModel:
        key = (provider, model_name)
        cached = self._model_cache.get(key)
        if cached is not None:
            return cached
        model = self._model_factory(provider, model_name)
        self._model_cache[key] = model
        return model

    async def invoke_structured(
        self,
        *,
        tier: ModelTier,
        schema: type[TModel],
        system_prompt: str,
        user_prompt: str,
        stage: str,
        budget_tracker: BudgetTracker | None = None,
    ) -> StructuredCallResult[TModel]:
        """Invoke primary (and optional fallback) model returning a Pydantic schema + delta."""
        if budget_tracker is not None:
            budget_tracker.check_available(stage=stage)

        targets = self.resolve_targets(tier)
        errors: list[str] = []
        messages = [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)]
        combined_prompt = f"{system_prompt}\n{user_prompt}"

        for provider, model_name, is_fallback in targets:
            try:
                model = self._get_model(provider, model_name)
            except LLMProviderUnavailableError as exc:
                errors.append(f"{provider}/{model_name}: {exc.message}")
                logger.warning(
                    "llm_provider_init_failed",
                    stage=stage,
                    tier=tier,
                    provider=provider,
                    model=model_name,
                    is_fallback=is_fallback,
                    reason=exc.message,
                )
                continue

            structured_runnable = model.with_structured_output(schema, include_raw=True)

            for attempt in range(1, self._max_attempts + 1):
                if budget_tracker is not None:
                    budget_tracker.check_available(stage=stage)

                effective_timeout = float(self._settings.sentinel_node_timeout_sec)
                if budget_tracker is not None:
                    effective_timeout = min(
                        effective_timeout,
                        max(1.0, budget_tracker.remaining_wall_clock_sec),
                    )

                started = time.perf_counter()
                try:
                    raw_response = await asyncio.wait_for(
                        structured_runnable.ainvoke(messages),
                        timeout=effective_timeout,
                    )
                    parsed, raw_msg = self._unwrap_structured_response(raw_response, schema)
                    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
                    prompt_tokens, completion_tokens = _extract_token_usage(
                        raw_msg,
                        prompt_fallback_text=combined_prompt,
                        parsed_output=parsed,
                    )
                    delta = BudgetUsage(
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        elapsed_ms=elapsed_ms,
                        llm_calls=1,
                    )
                    if budget_tracker is not None:
                        budget_tracker.record_delta(delta)

                    logger.info(
                        "llm_structured_call_succeeded",
                        stage=stage,
                        tier=tier,
                        provider=provider,
                        model=model_name,
                        used_fallback=is_fallback,
                        attempt=attempt,
                        prompt_tok_count=delta.prompt_tokens,
                        completion_tok_count=delta.completion_tokens,
                        elapsed_ms=delta.elapsed_ms,
                    )
                    return StructuredCallResult(
                        parsed=parsed,
                        usage_delta=delta,
                        provider=provider,
                        model=model_name,
                        used_fallback=is_fallback,
                    )
                except LLMBudgetExceededError:
                    raise
                except Exception as exc:
                    err_summary = (
                        f"{provider}/{model_name} (attempt {attempt}): {type(exc).__name__}"
                    )
                    errors.append(err_summary)
                    logger.warning(
                        "llm_structured_call_failed",
                        stage=stage,
                        tier=tier,
                        provider=provider,
                        model=model_name,
                        is_fallback=is_fallback,
                        attempt=attempt,
                        error_type=type(exc).__name__,
                    )
                    if attempt < self._max_attempts and self._retry_base_delay_sec > 0:
                        jitter = random.uniform(0.0, 0.25)  # noqa: S311
                        await asyncio.sleep(self._retry_base_delay_sec * attempt + jitter)

        raise LLMProviderUnavailableError(
            f"All configured LLM targets failed for stage '{stage}' ({tier}): "
            + "; ".join(errors),
            details={"stage": stage, "tier": tier, "attempts": errors},
        )

    @staticmethod
    def _unwrap_structured_response(
        response: Any,
        schema: type[TModel],
    ) -> tuple[TModel, Any]:
        """Handle both include_raw=True dict responses and direct BaseModel responses."""
        if isinstance(response, dict) and "parsed" in response:
            parsing_error = response.get("parsing_error")
            parsed_val = response.get("parsed")
            if parsing_error is not None or parsed_val is None:
                raise ValueError(f"Structured output parsing failed: {parsing_error}")
            validated = (
                parsed_val
                if isinstance(parsed_val, schema)
                else schema.model_validate(parsed_val)
            )
            return validated, response.get("raw")

        if isinstance(response, schema):
            return response, None
        return schema.model_validate(response), None
