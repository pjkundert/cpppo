# GNU Make. See AGENTS.md for the development and testing workflow.
SHELL := /bin/bash
.DEFAULT_GOAL := help

PYTHON ?= $(or $(PY3),$(CPPPO_PYTHON),$(if $(VIRTUAL_ENV),python,python3))
TARGET ?=
NIX_OPTS ?=
TZ := Canada/Mountain
PYTESTOPTS ?= -ra
TEST_ARGS ?=
DIST_DIR ?= dist
OPENER_SRC ?= $(HOME)/src/OpENer
EIPSCANNER_SRC ?= $(HOME)/src/EIPScanner

# Use a per-interpreter environment. Inside the flake, create it on demand
# unless the caller has already activated an environment in that shell.
VENV_DIR ?= $(CURDIR)/.venv
PYTHON_TAG = $(shell $(PYTHON) -c 'import platform, sys; print("-".join((platform.python_implementation().lower(), platform.python_version(), sys.platform)))')
VENV ?= $(VENV_DIR)/$(PYTHON_TAG)
VENV_OPTS ?=
USE_VENV ?= $(if $(VIRTUAL_ENV),,$(CPPPO_NIX_SHELL))
ifeq ($(USE_VENV),1)
RUN_PYTHON = "$(VENV)/bin/python"
TEST_ENV := venv-setup
else
RUN_PYTHON = $(PYTHON)
endif

# The interpreters the nix-grid target runs the suite on, and where each run's
# log and result go.  The tests bind fixed loopback ports, so runs can only
# proceed in parallel where each gets a private network namespace (Linux
# unprivileged user namespaces); otherwise they run one at a time.  Set
# GRID_ISOLATE= (empty) to force serial runs, or GRID_JOBS to limit parallelism.
# GRID_NETNS brings up loopback in a new network namespace as a mapped root,
# then runs its command in a nested user namespace as the invoking user, so
# tests that depend on file permissions see the usual uid.
GRID_TARGETS ?= py27 py311 py312 py313 py314
GRID_DIR ?= $(CURDIR)/.grid
GRID_NETNS = unshare --user --map-root-user --net sh -c 'ip link set lo up && exec unshare --user --map-user=$(shell id -u) --map-group=$(shell id -g) -- "$$@"' grid
GRID_ISOLATE ?= $(shell $(GRID_NETNS) true >/dev/null 2>&1 && echo 1)
GRID_JOBS ?= $(if $(GRID_ISOLATE),$(words $(GRID_TARGETS)),1)
GRID_RUNS = $(addprefix nix-grid-,$(GRID_TARGETS))
GRID_WRAP = $(if $(GRID_ISOLATE),$(GRID_NETNS))

.PHONY: help all test test-class1-interop test-artifacts test-readme venv venv-setup install build build-check wheel clean analyze pylint docs nix-docs nix-grid $(GRID_RUNS)
all: help

help:
	@printf '%s\n' 'Cpppo development targets (GNU Make)' \
	  '  make nix-test                       Run the suite on Nix CPython 3.13' \
	  '  make TARGET=py27 nix-test           Run the suite on Nix CPython 2.7' \
	  '  make nix-grid                       Run the suite on every Nix interpreter (GRID_TARGETS)' \
	  '  make TARGET=py312 nix-test-enip     Run matching *_test.py files' \
	  '  make nix-unit-client                Select tests by pytest keyword' \
	  '  make nix-test TEST_ARGS=path::test  Pass pytest paths or additional flags' \
	  '  make TARGET=interop nix-test-class1-interop  Build and test independent Class 1 peers' \
	  '  make TARGET=interop nix-test-artifacts       Test installed distributions and README examples' \
	  '  make nix-test-readme                Check README.org Python examples and output' \
	  '  make nix-venv-setup                 Create/update the test virtualenv' \
	  '  make nix-venv                       Open a shell in that virtualenv' \
	  '  make nix-build / nix-wheel         Build distributions / wheel only' \
	  '  make nix-install                   Install cpppo with optional dependencies' \
	  '  make nix-analyze / nix-pylint       Run linters' \
	  '  make nix-docs                       Export README.org to README.txt and README.pdf' \
	  '  make clean                         Remove local build and Python cache files' \
	  '  See AGENTS.md for interpreter, pytest, and serial options.'

# Run the suite on each GRID_TARGETS interpreter; TEST_ARGS and PYTESTOPTS pass
# through.  These explicit rules take precedence over the nix-% pattern below.
# Each virtualenv is provisioned (needing the network) before its isolated run.
# Provisioning runs one target at a time, since pip builds cpppo in the shared
# build/ directory; a run then finds its virtualenv current.
nix-grid:
	@rm -rf "$(GRID_DIR)"; mkdir -p "$(GRID_DIR)"; \
	for t in $(GRID_TARGETS); do \
	    echo "$$t: provisioning $$(date +%T)"; \
	    $(MAKE) --no-print-directory TARGET=$$t nix-venv-setup > "$(GRID_DIR)/$$t.log" 2>&1; \
	done; \
	echo "Testing $(GRID_TARGETS) with $(GRID_JOBS) job(s)$(if $(GRID_ISOLATE),, (no network isolation: serial)); logs in $(GRID_DIR)"; \
	$(MAKE) --no-print-directory -j$(GRID_JOBS) GRID_ISOLATE=$(GRID_ISOLATE) $(GRID_RUNS); \
	echo "== Grid results:"; cat "$(GRID_DIR)"/*.result; \
	! grep -q '^FAIL' "$(GRID_DIR)"/*.result

$(GRID_RUNS): nix-grid-%:
	@mkdir -p "$(GRID_DIR)"; log="$(GRID_DIR)/$*.log"; \
	echo "$*: started $$(date +%T)"; \
	if $(MAKE) --no-print-directory TARGET=$* nix-venv-setup >> "$$log" 2>&1 \
	   && $(GRID_WRAP) $(MAKE) --no-print-directory TARGET=$* nix-test >> "$$log" 2>&1; \
	then result=PASS; else result=FAIL; fi; \
	summary=$$(grep -E '^=+ .*(passed|failed|error|no tests ran).* in [0-9.]+ ?s' "$$log" | tail -1 | tr -d '='); \
	echo "$$result $*:$${summary:- (no pytest summary; see $$log)} [$$(date +%T)]" | tee "$(GRID_DIR)/$*.result"

# Export each README.org (DOCS) to README.txt and README.pdf beside it, with batch Emacs and LaTeX
# in the flake's docs shell.  No code block runs (:eval never-export): the examples' results are
# exported as recorded, and the ditaa figures as committed (images/*.png); the text shows each
# figure's ASCII source instead.  UTF-8 text matches the committed README.txt (the batch default
# is plain ASCII).  Emacs 30 refuses remote resources in batch mode, so allow the logo's host.
DOCS		= README.org server/enip/README.org
DOC_RENDER_EVAL = (progn \
	    (require (quote ox-ascii)) (require (quote ox-latex)) (require (quote ob-ditaa)) \
	    (setq org-ascii-charset (quote utf-8)) \
	    (setq org-safe-remote-resources (list "\\`https://perry\\.kundert\\.ca/")) \
	    (setq org-babel-default-header-args \
		  (cons (cons :eval "never-export") org-babel-default-header-args)) \
	    (setq org-babel-default-header-args:ditaa \
		  (append (list (cons :eval "never-export") (cons :exports "code")) \
			  (assq-delete-all :exports (copy-alist org-babel-default-header-args:ditaa)))) \
	    (org-ascii-export-to-ascii) \
	    (setcdr (assq :exports org-babel-default-header-args:ditaa) "results") \
	    (org-latex-export-to-pdf))

docs: $(DOCS)
	for doc in $(DOCS); do emacs --batch "$$doc" --eval '$(DOC_RENDER_EVAL)' || exit 1; done

nix-docs:
	nix develop "./#docs" $(NIX_OPTS) --command make docs

# Use the flake's interpreter and GNU Make, even when invoked from another venv.
nix-%:
	nix develop "./$(if $(TARGET),#$(TARGET))" $(NIX_OPTS) --command make "$*"

# The stamp is written only after dependency installation succeeds. A failed
# install can be retried in the same environment.
venv-setup:
	@set -e; \
	venv="$(VENV)"; stamp="$$venv/.cpppo-installed"; \
	if ! "$$venv/bin/python" -c 'import sys' >/dev/null 2>&1; then \
	    rm -f "$$stamp"; \
	    if $(PYTHON) -c 'import sys; sys.exit(sys.version_info[0] != 2)'; then \
	        bootstrap="$(VENV_DIR)/.py27-bootstrap"; \
	        if ! PYTHONPATH="$$bootstrap" $(PYTHON) -c 'import virtualenv' >/dev/null 2>&1; then \
	            $(PYTHON) -m pip install --target "$$bootstrap" 'virtualenv==20.15.1'; \
	        fi; \
	        PYTHONPATH="$$bootstrap" $(PYTHON) -m virtualenv --no-periodic-update \
	            --app-data "$$bootstrap/app-data" $(VENV_OPTS) "$$venv"; \
	    else \
	        $(PYTHON) -m venv $(VENV_OPTS) "$$venv"; \
	    fi; \
	fi; \
	for input in Makefile MANIFEST.in setup.py version.py requirements*.txt; do \
	    if [ "$$input" -nt "$$stamp" ]; then rm -f "$$stamp"; break; fi; \
	done; \
	if [ ! -f "$$stamp" ]; then \
	    "$$venv/bin/python" -m pip install -c requirements-cpython27.txt '.[all,tests]'; \
	    touch "$$stamp"; \
	fi

venv: venv-setup
	@echo "Activating $(VENV)"
	@bash --init-file "$(VENV)/bin/activate" -i

# Keep options common to all pytest entry points. SERIAL_TEST is inherited or
# supplied on the make command line when the serial ports are configured.
PYTEST = TZ="$(TZ)" $(RUN_PYTHON) -m pytest $(PYTESTOPTS)

test: $(TEST_ENV)
	$(PYTEST) $(TEST_ARGS)

test-class1-interop: $(TEST_ENV)
	TZ="$(TZ)" $(RUN_PYTHON) tools/class1_interop.py "$(OPENER_SRC)" "$(EIPSCANNER_SRC)" $(PYTESTOPTS) $(TEST_ARGS)

test-artifacts: $(TEST_ENV)
	TZ="$(TZ)" $(RUN_PYTHON) tools/class1_interop.py --dist-dir "$(DIST_DIR)" \
	  "$(OPENER_SRC)" "$(EIPSCANNER_SRC)" $(PYTESTOPTS) $(TEST_ARGS)

test-readme: $(TEST_ENV)
	$(RUN_PYTHON) -I tools/readme_check.py README.org

test-%: $(TEST_ENV)
	@files=(); \
	while IFS= read -r file; do files+=("$$file"); done < <( \
	    find . \( -name .git -o -name .venv -o -name build -o -name dist \) -prune \
	        -o -type f -name '*$*_test.py' -print | sort ); \
	if [ "$${#files[@]}" -eq 0 ]; then echo 'No test files match $*' >&2; exit 1; fi; \
	$(PYTEST) "$${files[@]}" $(TEST_ARGS)

unit-%: $(TEST_ENV)
	$(PYTEST) -k "$*" $(TEST_ARGS)

build: $(TEST_ENV)
	$(RUN_PYTHON) -m build --no-isolation --outdir "$(DIST_DIR)"

build-check: $(TEST_ENV)
	$(RUN_PYTHON) -m build --version

wheel: $(TEST_ENV)
	$(RUN_PYTHON) -m build --no-isolation --wheel --outdir "$(DIST_DIR)"

install: $(TEST_ENV)
	$(RUN_PYTHON) -m pip install -c requirements-cpython27.txt '.[all]'

install-%: $(TEST_ENV)
	$(RUN_PYTHON) -m pip install -c requirements-cpython27.txt -r requirements-$*.txt

analyze: $(TEST_ENV)
	$(RUN_PYTHON) -m flake8 -j 1 --max-line-length=110 \
	  --ignore=F401,E201,E202,E221,E223,E226,E231,E242,E272,E701,E702,W191,W291,W503,W293,W391,E \
	  --extend-exclude='__init__.py,.venv,.nix-py2-bootstrap,build,dist' .

pylint: $(TEST_ENV)
	$(RUN_PYTHON) -m pylint . --disable=W,C,R --ignore=.venv,.nix-py2-bootstrap,build,dist

clean:
	rm -rf MANIFEST build dist auto *.egg-info .pytest_cache .grid
	find . \( -name .git -o -name .venv \) -prune \
	    -o -name '__pycache__' -prune -exec rm -rf {} + \
	    -o -name '*.pyc' -type f -exec rm -f {} +

print-%:
	@printf '%s\n' '$* = $($*)' "origin: $(origin $*)"
