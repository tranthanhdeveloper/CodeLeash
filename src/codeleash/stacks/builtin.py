"""Built-in StackPacks for Python, Node.js, Xcode/Swift, Go, Rust, and Docker."""

from __future__ import annotations

from . import StackPack

PYTHON_PACK = StackPack(
    name="python",
    extensions=(".py",),
    manifest_patterns=("pyproject.toml", "requirements.txt", "setup.py"),
    ignored_dirs=("__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", "htmlcov", ".tox", ".eggs"),
    verifiers={
        "pytest": None,
        "python3": None,
        "ruff": ["check"],
    },
    job_binaries={
        "pytest": None,
        "mypy": None,
        "ruff": ["check", "format"],
        "python3": None,
        "make": None,
    },
    repo_check_binaries={
        "python3": None,
        "ruff": ["check"],
        "mypy": None,
    },
    service_binaries=("python3",),
)

NODEJS_PACK = StackPack(
    name="nodejs",
    extensions=(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte"),
    manifest_patterns=("package.json",),
    ignored_dirs=("node_modules", ".next", ".nuxt", "dist", "coverage", ".turbo", ".cache"),
    verifiers={
        "npm": ["test", "run"],
        "pnpm": ["test", "run"],
        "yarn": ["test", "run"],
        "bun": ["test", "run"],
        "npx": ["vitest", "jest", "tsc", "eslint", "biome", "playwright", "next", "vite"],
    },
    job_binaries={
        "npm": ["test", "run", "ci", "install"],
        "pnpm": ["test", "run", "install"],
        "yarn": ["test", "run", "install"],
        "bun": ["test", "run", "install"],
        "npx": ["vitest", "jest", "tsc", "eslint", "biome", "playwright", "next", "vite"],
    },
    repo_check_binaries={
        "npx": ["eslint", "tsc", "biome", "prettier"],
    },
    service_binaries=("npm", "pnpm", "yarn", "bun", "npx", "node"),
)

SWIFT_PACK = StackPack(
    name="xcode/swift",
    extensions=(".swift",),
    manifest_patterns=("Package.swift",),
    ignored_dirs=("DerivedData", "Pods", ".swiftpm", ".build", "build"),
    verifiers={
        "swift": ["test", "build", "package"],
        "swiftc": None,
        "swiftlint": ["lint", "version"],
    },
    job_binaries={
        "xcodebuild": None,
        "swift": ["test", "build", "package"],
        "swiftlint": ["lint", "version"],
    },
    repo_check_binaries={
        "swiftlint": ["lint", "version"],
    },
)

GO_PACK = StackPack(
    name="go",
    extensions=(".go",),
    manifest_patterns=("go.mod",),
    verifiers={
        "go": ["test", "vet", "build"],
        "golangci-lint": ["run", "version"],
    },
    job_binaries={
        "go": ["test", "vet", "build"],
        "golangci-lint": ["run", "version"],
    },
    repo_check_binaries={
        "go": ["vet"],
        "golangci-lint": ["run"],
    },
    service_binaries=("go",),
)

RUST_PACK = StackPack(
    name="rust",
    extensions=(".rs",),
    manifest_patterns=("Cargo.toml",),
    ignored_dirs=("target",),
    verifiers={
        "cargo": ["test", "check", "clippy", "build"],
    },
    job_binaries={
        "cargo": ["test", "check", "clippy", "build"],
    },
    repo_check_binaries={
        "cargo": ["check", "clippy"],
    },
    service_binaries=("cargo",),
)

DOCKER_PACK = StackPack(
    name="docker",
    manifest_patterns=("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "Dockerfile"),
    verifiers={
        "docker": ["ps", "images", "version", "info"],
    },
    job_binaries={
        "docker": ["build", "compose"],
    },
    service_binaries=("docker",),
)

BUILTIN_PACKS: tuple[StackPack, ...] = (
    PYTHON_PACK,
    NODEJS_PACK,
    SWIFT_PACK,
    GO_PACK,
    RUST_PACK,
    DOCKER_PACK,
)
