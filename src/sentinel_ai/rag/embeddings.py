"""Provider-agnostic dense embeddings and lightweight BM25-inspired TF sparse encoder.

Dense providers:
- `fastembed` (default): local CPU ONNX (`BAAI/bge-small-en-v1.5`, 384d; zero API keys).
- `gemini`: `langchain-google-genai` (`models/gemini-embedding-001`, 3072d).
- `openai`: `langchain-openai` (`text-embedding-3-small`, 1536d).
- `ollama`: `langchain-ollama` (`nomic-embed-text`, 768d).
- `HashDenseProvider`: deterministic offline provider strictly for pure unit tests.

Sparse providers:
- `bm25_cyber` (default): lightweight BM25-inspired term-frequency (TF) sparse encoder
  combined with Qdrant's native collection-level `Modifier.IDF` (not full corpus-calibrated
  BM25; requires zero corpus-statistics infrastructure). Preserves cybersecurity compound
  identifiers (`T1059.001`, `CVE-2024-3094`, `lsass.exe`, `eventid:4688`) alongside sub-tokens
  and maps terms via deterministic 31-bit BLAKE2b hashing for cross-restart stability.
- `fastembed_bm25`: optional `fastembed` `Qdrant/bm25` sparse encoder.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any, Protocol, runtime_checkable

from sentinel_ai.config.settings import EmbeddingSpec, Settings
from sentinel_ai.domain.exceptions import KnowledgeStoreError
from sentinel_ai.rag.models import SparseEmbedding

# Standard English stopwords excluded from sparse vectors (technical tokens kept intact)
_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
    }
)

# Captures compound cybersecurity tokens such as T1059.001, CVE-2024-3094, lsass.exe,
# eventid:4688, -enc, winword.exe, sha256, etc.
_CYBER_TOKEN_RE = re.compile(
    r"(?:cve-\d{4}-\d{4,7}"
    r"|t\d{4}(?:\.\d{3})?"
    r"|cwe-\d{1,5}"
    r"|eventid[:_\s-]?\d{3,5}"
    r"|[a-z0-9][a-z0-9_.\-/\\:]{1,63})",
    re.IGNORECASE,
)
_SUBTOKEN_SPLIT_RE = re.compile(r"[.\-/\\:_]+")
_HASH_MASK_31 = 0x7FFF_FFFF


def stable_token_index(token: str) -> int:
    """Hash a normalized token to a deterministic 31-bit unsigned integer index via BLAKE2b."""
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=4).digest()
    return int.from_bytes(digest, byteorder="big") & _HASH_MASK_31


def tokenize_cyber_text(text: str) -> list[str]:
    """Tokenize cybersecurity prose preserving exact compound IDs and splitting sub-tokens."""
    if not text:
        return []

    tokens: list[str] = []
    for match in _CYBER_TOKEN_RE.finditer(text):
        raw = match.group(0).strip("._-/\\:").lower()
        if not raw or len(raw) < 2 or raw in _STOPWORDS:
            continue

        # Normalize "eventid 4688" / "eventid:4688" -> "eventid:4688" + "4688"
        if raw.startswith("eventid"):
            digits = re.sub(r"\D+", "", raw)
            if digits:
                tokens.append(f"eventid:{digits}")
                tokens.append(digits)
            continue

        tokens.append(raw)

        # Also emit constituent sub-tokens for compound identifiers (e.g. T1059.001 -> t1059, 001;
        # CVE-2024-3094 -> cve, 2024, 3094; lsass.exe -> lsass, exe)
        parts = _SUBTOKEN_SPLIT_RE.split(raw)
        if len(parts) > 1:
            for part in parts:
                if len(part) >= 2 and part not in _STOPWORDS and part != raw:
                    tokens.append(part)

    return tokens


@runtime_checkable
class DenseEmbeddingProvider(Protocol):
    """Provider-agnostic interface for dense semantic text embeddings."""

    @property
    def provider_name(self) -> str:
        """Canonical provider identifier stored in the Qdrant manifest."""
        ...

    @property
    def model_name(self) -> str:
        """Concrete model identifier stored in the Qdrant manifest."""
        ...

    @property
    def dimension(self) -> int:
        """Expected dense embedding vector dimensionality."""
        ...

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed one or more document chunks into dense float vectors."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a single search query into a dense float vector."""
        ...


@runtime_checkable
class SparseEmbeddingProvider(Protocol):
    """Provider-agnostic interface for sparse lexical embeddings."""

    @property
    def provider_name(self) -> str:
        """Canonical sparse provider identifier stored in the Qdrant manifest."""
        ...

    def embed_documents(self, texts: list[str]) -> list[SparseEmbedding]:
        """Encode document chunks into sparse term vectors."""
        ...

    def embed_query(self, text: str) -> SparseEmbedding:
        """Encode a query into a sparse term vector."""
        ...


class CyberTFBM25SparseProvider:
    """Lightweight BM25-inspired TF sparse encoder paired with Qdrant native Modifier.IDF.

    Uses a fixed reference document length (`ref_dl=120`) for TF saturation rather than a
    corpus-calibrated average document length store; Qdrant's native `Modifier.IDF` provides
    collection-level IDF weighting at query time.
    """

    def __init__(
        self,
        *,
        k1: float = 1.2,
        b: float = 0.75,
        ref_dl: float = 120.0,
    ) -> None:
        self._k1 = k1
        self._b = b
        self._ref_dl = max(1.0, ref_dl)

    @property
    def provider_name(self) -> str:
        return "bm25_cyber"

    def embed_documents(self, texts: list[str]) -> list[SparseEmbedding]:
        """Encode documents using BM25-inspired saturated term frequency weights."""
        results: list[SparseEmbedding] = []
        for text in texts:
            tokens = tokenize_cyber_text(text)
            if not tokens:
                results.append(SparseEmbedding())
                continue

            counts = Counter(tokens)
            dl = float(len(tokens))
            denom_norm = self._k1 * (1.0 - self._b + self._b * (dl / self._ref_dl))

            index_weights: dict[int, float] = {}
            for token, tf in counts.items():
                weight = (tf * (self._k1 + 1.0)) / (tf + denom_norm)
                idx = stable_token_index(token)
                index_weights[idx] = index_weights.get(idx, 0.0) + float(weight)

            sorted_items = sorted(index_weights.items())
            results.append(
                SparseEmbedding(
                    indices=[idx for idx, _ in sorted_items],
                    values=[round(val, 6) for _, val in sorted_items],
                )
            )
        return results

    def embed_query(self, text: str) -> SparseEmbedding:
        """Encode a query with unit-weighted unique terms (Qdrant applies Modifier.IDF)."""
        tokens = tokenize_cyber_text(text)
        if not tokens:
            return SparseEmbedding()

        index_weights: dict[int, float] = {}
        for token in dict.fromkeys(tokens):
            idx = stable_token_index(token)
            index_weights[idx] = index_weights.get(idx, 0.0) + 1.0

        sorted_items = sorted(index_weights.items())
        return SparseEmbedding(
            indices=[idx for idx, _ in sorted_items],
            values=[float(val) for _, val in sorted_items],
        )


class FastEmbedBM25SparseProvider:
    """Optional sparse provider backed by fastembed's `Qdrant/bm25` model."""

    def __init__(self, model_name: str = "Qdrant/bm25") -> None:
        self._model_name = model_name
        self._model: Any = None

    @property
    def provider_name(self) -> str:
        return "fastembed_bm25"

    def _get_model(self) -> Any:
        if self._model is None:
            from fastembed import SparseTextEmbedding

            self._model = SparseTextEmbedding(model_name=self._model_name)
        return self._model

    def embed_documents(self, texts: list[str]) -> list[SparseEmbedding]:
        if not texts:
            return []
        model = self._get_model()
        out: list[SparseEmbedding] = []
        for vec in model.embed(texts):
            out.append(
                SparseEmbedding(
                    indices=[int(i) for i in vec.indices.tolist()],
                    values=[float(v) for v in vec.values.tolist()],
                )
            )
        return out

    def embed_query(self, text: str) -> SparseEmbedding:
        model = self._get_model()
        vec = next(iter(model.query_embed(text)))
        return SparseEmbedding(
            indices=[int(i) for i in vec.indices.tolist()],
            values=[float(v) for v in vec.values.tolist()],
        )


class FastEmbedDenseProvider:
    """Local zero-API-key CPU ONNX dense embedding provider via `fastembed`."""

    def __init__(self, spec: EmbeddingSpec) -> None:
        self._spec = spec
        self._model: Any = None

    @property
    def provider_name(self) -> str:
        return "fastembed"

    @property
    def model_name(self) -> str:
        return self._spec.model_name

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    def _get_model(self) -> Any:
        if self._model is None:
            from fastembed import TextEmbedding

            self._model = TextEmbedding(model_name=self._spec.model_name)
        return self._model

    def _validate_dim(self, vector: list[float]) -> list[float]:
        if len(vector) != self._spec.dimension:
            raise KnowledgeStoreError(
                f"FastEmbed model '{self._spec.model_name}' produced {len(vector)}d vector, "
                f"expected {self._spec.dimension}d."
            )
        return vector

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._get_model()
        return [self._validate_dim([float(x) for x in vec.tolist()]) for vec in model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        model = self._get_model()
        vec = next(iter(model.query_embed(text)))
        return self._validate_dim([float(x) for x in vec.tolist()])


class GeminiDenseProvider:
    """Gemini dense embedding provider backed by `langchain-google-genai`."""

    def __init__(self, spec: EmbeddingSpec, *, api_key: str) -> None:
        self._spec = spec
        self._api_key = api_key
        self._client: Any = None

    @property
    def provider_name(self) -> str:
        return "gemini"

    @property
    def model_name(self) -> str:
        return self._spec.model_name

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    def _get_client(self) -> Any:
        if self._client is None:
            from langchain_google_genai import GoogleGenerativeAIEmbeddings
            from pydantic import SecretStr

            self._client = GoogleGenerativeAIEmbeddings(
                model=self._spec.model_name,
                api_key=SecretStr(self._api_key),
            )
        return self._client

    def _validate_dim(self, vector: list[float]) -> list[float]:
        if len(vector) != self._spec.dimension:
            raise KnowledgeStoreError(
                f"Gemini model '{self._spec.model_name}' produced {len(vector)}d vector, "
                f"expected {self._spec.dimension}d (set SENTINEL_EMBEDDING_DIM if customized)."
            )
        return vector

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        raw = self._get_client().embed_documents(texts)
        return [self._validate_dim([float(x) for x in vec]) for vec in raw]

    def embed_query(self, text: str) -> list[float]:
        raw = self._get_client().embed_query(text)
        return self._validate_dim([float(x) for x in raw])


class OpenAIDenseProvider:
    """OpenAI dense embedding provider backed by `langchain-openai`."""

    def __init__(self, spec: EmbeddingSpec, *, api_key: str) -> None:
        self._spec = spec
        self._api_key = api_key
        self._client: Any = None

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def model_name(self) -> str:
        return self._spec.model_name

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    def _get_client(self) -> Any:
        if self._client is None:
            from langchain_openai import OpenAIEmbeddings
            from pydantic import SecretStr

            kwargs: dict[str, Any] = {
                "model": self._spec.model_name,
                "api_key": SecretStr(self._api_key),
            }
            if self._spec.model_name.startswith("text-embedding-3-"):
                kwargs["dimensions"] = self._spec.dimension
            self._client = OpenAIEmbeddings(**kwargs)
        return self._client

    def _validate_dim(self, vector: list[float]) -> list[float]:
        if len(vector) != self._spec.dimension:
            raise KnowledgeStoreError(
                f"OpenAI model '{self._spec.model_name}' produced {len(vector)}d vector, "
                f"expected {self._spec.dimension}d."
            )
        return vector

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        raw = self._get_client().embed_documents(texts)
        return [self._validate_dim([float(x) for x in vec]) for vec in raw]

    def embed_query(self, text: str) -> list[float]:
        raw = self._get_client().embed_query(text)
        return self._validate_dim([float(x) for x in raw])


class OllamaDenseProvider:
    """Local Ollama dense embedding provider backed by `langchain-ollama`."""

    def __init__(self, spec: EmbeddingSpec, *, base_url: str) -> None:
        self._spec = spec
        self._base_url = base_url
        self._client: Any = None

    @property
    def provider_name(self) -> str:
        return "ollama"

    @property
    def model_name(self) -> str:
        return self._spec.model_name

    @property
    def dimension(self) -> int:
        return self._spec.dimension

    def _get_client(self) -> Any:
        if self._client is None:
            from langchain_ollama import OllamaEmbeddings

            self._client = OllamaEmbeddings(
                model=self._spec.model_name,
                base_url=self._base_url,
            )
        return self._client

    def _validate_dim(self, vector: list[float]) -> list[float]:
        if len(vector) != self._spec.dimension:
            raise KnowledgeStoreError(
                f"Ollama model '{self._spec.model_name}' produced {len(vector)}d vector, "
                f"expected {self._spec.dimension}d."
            )
        return vector

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        raw = self._get_client().embed_documents(texts)
        return [self._validate_dim([float(x) for x in vec]) for vec in raw]

    def embed_query(self, text: str) -> list[float]:
        raw = self._get_client().embed_query(text)
        return self._validate_dim([float(x) for x in raw])


class HashDenseProvider:
    """Deterministic zero-network feature-hashed dense provider strictly for unit tests."""

    def __init__(self, *, dimension: int = 64, model_name: str = "deterministic-hash-v1") -> None:
        self._dimension = dimension
        self._model_name = model_name

    @property
    def provider_name(self) -> str:
        return "hash_test"

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def dimension(self) -> int:
        return self._dimension

    def _encode_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dimension
        tokens = tokenize_cyber_text(text)
        if not tokens:
            vec[0] = 1.0
            return vec
        for token in tokens:
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "big") % self._dimension
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[bucket] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._encode_one(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._encode_one(text)


def create_dense_embedding_provider(settings: Settings) -> DenseEmbeddingProvider:
    """Instantiate the configured DenseEmbeddingProvider with explicit model/dim resolution."""
    spec = settings.resolve_embedding_spec()

    if spec.provider == "fastembed":
        return FastEmbedDenseProvider(spec)

    if spec.provider == "gemini":
        if settings.gemini_api_key is None:
            raise KnowledgeStoreError(
                "GEMINI_API_KEY is required when SENTINEL_EMBEDDING_PROVIDER=gemini."
            )
        return GeminiDenseProvider(spec, api_key=settings.gemini_api_key.get_secret_value())

    if spec.provider == "openai":
        if settings.openai_api_key is None:
            raise KnowledgeStoreError(
                "OPENAI_API_KEY is required when SENTINEL_EMBEDDING_PROVIDER=openai."
            )
        return OpenAIDenseProvider(spec, api_key=settings.openai_api_key.get_secret_value())

    if spec.provider == "ollama":
        return OllamaDenseProvider(spec, base_url=settings.sentinel_ollama_base_url)

    raise KnowledgeStoreError(f"Unsupported embedding provider: {spec.provider}")


def create_sparse_embedding_provider(settings: Settings) -> SparseEmbeddingProvider:
    """Instantiate the configured SparseEmbeddingProvider."""
    if settings.sentinel_sparse_provider == "bm25_cyber":
        return CyberTFBM25SparseProvider()
    if settings.sentinel_sparse_provider == "fastembed_bm25":
        return FastEmbedBM25SparseProvider()
    raise KnowledgeStoreError(f"Unsupported sparse provider: {settings.sentinel_sparse_provider}")
