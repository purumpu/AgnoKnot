# Lab of AgnoKnot. Targets that call docker, containerlab or nft run as root: sudo make <target>.
# lab-secrets runs as the ordinary user. See lab/README.md for the order.

IOL_L3_IMAGE ?= vrnetlab/cisco_iol:26.02.01
IOL_L2_IMAGE ?= vrnetlab/cisco_iol:L2-26.02.01
CHR_IMAGE    ?= mikrotik/chr:7.24.5
FRR_IMAGE    ?= agnoknot/frr-ssh:10.4.1
VAULT_IMAGE  ?= hashicorp/vault:latest
SYSTEM_IMAGE ?= agnoknot/system:0.1.0

NETEM_DELAY  ?= 40ms
NETEM_JITTER ?= 5ms
NETEM_LOSS   ?= 0.5

LAB_OWNER   := $(or $(SUDO_USER),$(USER))
LAB_SECRETS ?= $(shell getent passwd $(LAB_OWNER) | cut -d: -f6)/.agnoknot-lab
export IOL_L3_IMAGE IOL_L2_IMAGE CHR_IMAGE FRR_IMAGE VAULT_IMAGE SYSTEM_IMAGE LAB_SECRETS

SHELL       := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

TOPO       := lab/agnoknot.clab.yml
SCALE_TOPO := lab/agnoknot-scale.clab.yml
LOGS       := lab/logs
VAULT_ADDR := https://10.255.0.5:8200
SCALE_VAULT_ADDR := https://10.255.1.5:8200
VAULT_UID  ?= 100
STAMP       = $(shell date +%Y%m%d-%H%M%S)
# Role of the caller for commands that log in to Vault: engineer, scheduler or auditor.
ROLE       ?= engineer
APPROLE     = -e AGNOKNOT_APPROLE=/run/approle/$(ROLE)
# Python in the system container imports agnoknot from the mounted repository, not from the image:
# a change of the code needs no lab-build (only a change of dependencies or of the Dockerfile does).
SRC         = -e PYTHONPATH=/work/repo/src -e PYTHONDONTWRITEBYTECODE=1

# Secrets go to docker exec through the environment of the docker client only.
define provision
	set -a; . $(LAB_SECRETS)/lab.env; set +a; \
	export NETOPS_PASSWORD="$$(cat $(LAB_SECRETS)/netops_password)"; \
	export NETOPS_KEY="$$(cat $(LAB_SECRETS)/netops_key)"; \
	export NETOPS_PUBKEY="$$(cat $(LAB_SECRETS)/netops_key.pub)"; \
	$(if $(3),export VAULT_TOKEN="$$(python3 -c 'import json; import sys; print(json.load(open(sys.argv[1]))["root_token"])' $(LAB_SECRETS)/vault-init.json)";) \
	log=$(LOGS)/provision-$(2)-$(STAMP).log; \
	docker exec -e LAB_INIT_USER -e LAB_INIT_PASSWORD -e NETOPS_PASSWORD -e NETOPS_KEY -e NETOPS_PUBKEY \
		$(if $(3),-e VAULT_TOKEN) $(SRC) $(1) python /opt/lab/provision.py /work/inventory $(if $(3),,--no-vault) \
		2>&1 | tee $$log || status=$$?; chown $(LAB_OWNER): $$log; exit $${status:-0}
endef

.PHONY: lab-secrets lab-build lab-isolate lab-unisolate lab-up lab-provision lab-down lab-check \
	lab-collect lab-show lab-deploy lab-rollback lab-drift lab-report lab-journal test-lab lab-scale-up lab-scale-down \
	secrets-present vault-data exp-coverage exp-extensibility exp-journal exp-security exp-faults exp-drift exp-deploy exp-compat

lab-secrets:
	lab/scripts/secrets.sh $(LAB_SECRETS)

secrets-present:
	@for f in lab.env netops_password netops_key netops_key.pub tls/ca.crt tls/vault.crt tls/vault.key; do \
		test -s $(LAB_SECRETS)/$$f || { echo "missing $(LAB_SECRETS)/$$f: run 'make lab-secrets' first"; exit 1; }; \
	done

lab-build:
	docker build -t $(FRR_IMAGE) lab/images/frr-ssh
	docker build -t $(SYSTEM_IMAGE) -f lab/images/agnoknot/Dockerfile .

lab-isolate:
	nft -f lab/nftables.nft
	@echo "nftables table inet agnoknot_lab loaded"

lab-unisolate:
	nft delete table inet agnoknot_lab || true

# The Vault container runs as uid VAULT_UID and must own its storage directory and its TLS key.
# approle/ exists before deploy, because the system container mounts it; vault_init fills it.
vault-data:
	mkdir -p $(LAB_SECRETS)/vault-data $(LAB_SECRETS)/approle
	chown -R $(VAULT_UID):$$(id -g $(LAB_OWNER)) $(LAB_SECRETS)/vault-data
	chmod 770 $(LAB_SECRETS)/vault-data
	chown $(VAULT_UID) $(LAB_SECRETS)/tls/vault.key $(LAB_SECRETS)/tls/vault.crt
	chmod 400 $(LAB_SECRETS)/tls/vault.key
	chmod 444 $(LAB_SECRETS)/tls/vault.crt
	chown $(LAB_OWNER): $(LAB_SECRETS)/approle
	chmod 700 $(LAB_SECRETS)/approle

lab-up: secrets-present vault-data lab-isolate
	@if [ -n "$$(docker ps -q --filter label=containerlab=agnoknot-scale)" ]; then \
		echo "The scale topology is running: stop it with 'sudo make lab-scale-down' (both use one Vault storage)."; \
		exit 1; \
	fi
	@mkdir -p $(LOGS)
	containerlab deploy -t $(TOPO)
	$(MAKE) --no-print-directory lab-provision

# Steps after deploy; can be repeated on a running topology.
lab-provision: secrets-present
	@mkdir -p $(LOGS)
	for itf in eth1 eth2; do \
		containerlab tools netem set -n clab-agnoknot-wan1 -i $$itf \
			--delay $(NETEM_DELAY) --jitter $(NETEM_JITTER) --loss $(NETEM_LOSS); \
	done
	python3 lab/scripts/vault_init.py $(VAULT_ADDR) $(LAB_SECRETS) $(LAB_OWNER)
	@$(call provision,clab-agnoknot-agnoknot,agnoknot,vault)

lab-down:
	containerlab destroy -t $(TOPO) --cleanup

# Without the nftables table the lab is not isolated: stop at once, nothing else is checked.
lab-check:
	@mkdir -p $(LOGS); log=$(LOGS)/check-$(STAMP).log; \
	{ echo "# lab-check $$(date -Is)"; \
	  if nft list table inet agnoknot_lab >/dev/null 2>&1; then echo "PASS nftables table inet agnoknot_lab is loaded"; \
	  else echo "FAIL nftables table inet agnoknot_lab is not loaded: the lab is not isolated, run 'sudo make lab-up'"; \
	    exit 1; fi; \
	  docker exec $(SRC) clab-agnoknot-agnoknot python /opt/lab/check.py /work/inventory --vault 10.255.0.5 || rc=1; \
	  docker exec clab-agnoknot-lan1 python3 /opt/lab/check.py --isolation-only --node lan1 --host 10.255.0.1 \
		|| rc=1; \
	  exit $${rc:-0}; \
	} 2>&1 | tee $$log || status=$$?; chown $(LAB_OWNER): $$log; exit $${status:-0}

# Running configurations of all devices -> lab/logs/running/<device>.cfg (secrets masked).
# Credentials come from Vault with the AppRole of ROLE. Every run writes to its own directory
# in the system container, so no stale files are copied.
lab-collect:
	@mkdir -p $(LOGS)/running; log=$(LOGS)/collect-$(STAMP).log; dir=/tmp/running-$(STAMP); \
	{ docker exec $(APPROLE) $(SRC) clab-agnoknot-agnoknot python /opt/lab/collect.py /work/inventory $$dir \
		|| status=$$?; \
	  docker cp clab-agnoknot-agnoknot:$$dir/. $(LOGS)/running/ || status=$${status:-1}; \
	  exit $${status:-0}; \
	} 2>&1 | tee $$log || status=$$?; chown -R $(LAB_OWNER): $$log $(LOGS)/running; exit $${status:-0}

# Output of a read-only command, secrets masked:
# sudo make lab-show ARGS="--device core1 --command 'show file systems'"
lab-show:
	@mkdir -p $(LOGS); log=$(LOGS)/show-$(STAMP).log; \
	docker exec $(APPROLE) $(SRC) clab-agnoknot-agnoknot python /opt/lab/collect.py /work/inventory $(ARGS) \
		2>&1 | tee $$log || status=$$?; chown $(LAB_OWNER): $$log; exit $${status:-0}

# The system itself, as ROLE: the model is read from the mounted repository so that its commit is
# known; the journal and the drift reports go to lab/logs. Exit codes of agnoknot are kept.
# sudo make lab-deploy ARGS="--dry-run"; sudo make lab-drift; sudo make lab-journal ROLE=auditor ARGS=verify
SYSTEM = docker exec $(APPROLE) $(SRC) -e AGNOKNOT_JOURNAL=/work/logs/journal.jsonl \
	-e AGNOKNOT_REPORTS=/work/logs/reports -w /work/repo clab-agnoknot-agnoknot
CLI = python -m agnoknot.cli

define system
	@mkdir -p $(LOGS); log=$(LOGS)/$(1)-$(STAMP).log; \
	$(SYSTEM) $(2) > $$log 2>&1 || status=$$?; cat $$log; \
	chown -R $(LAB_OWNER): $$log $(LOGS)/journal.jsonl $(LOGS)/reports 2>/dev/null; exit $${status:-0}
endef

lab-deploy:
	$(call system,deploy,$(CLI) deploy -m inventory $(ARGS))

lab-rollback:
	$(call system,rollback,$(CLI) rollback -m inventory $(ARGS))

lab-drift:
	$(call system,drift,$(CLI) drift -m inventory $(ARGS))

lab-report:
	$(call system,report,$(CLI) report $(ARGS))

lab-journal:
	$(call system,journal,$(CLI) journal $(ARGS))

# Regression on the running lab (tests marked lab): a full deployment, then no drift on any device.
test-lab:
	$(call system,test-lab,python -m pytest -p no:cacheprovider -m lab tests/test_stand.py $(ARGS))

# Vault of the scale lab uses the storage of the working lab, so the working lab must be stopped.
lab-scale-up: secrets-present vault-data lab-isolate
	@if [ -n "$$(docker ps -q --filter label=containerlab=agnoknot)" ]; then \
		echo "The working topology is running: stop it with 'sudo make lab-down' (both use one Vault storage)."; \
		exit 1; \
	fi
	@mkdir -p $(LOGS)
	containerlab deploy -t $(SCALE_TOPO)
	python3 lab/scripts/vault_init.py $(SCALE_VAULT_ADDR) $(LAB_SECRETS) $(LAB_OWNER)
	@$(call provision,clab-agnoknot-scale-agnoknot,scale,vault)

lab-scale-down:
	containerlab destroy -t $(SCALE_TOPO) --cleanup

# Experiments. Each writes CSV to experiments/results/ and a figure to experiments/figures/.
# Targets without the lab run as the ordinary user: make exp-coverage.
PY := .venv/bin/python

exp-coverage:
	$(PY) experiments/coverage/run.py
	$(PY) experiments/coverage/plot.py

# VyOS added in a temporary copy of the working tree; the repository is not changed.
exp-extensibility:
	$(PY) experiments/extensibility/run.py
	$(PY) experiments/extensibility/plot.py

# Tampering with a copy of lab/logs/journal.jsonl (synthetic journal if there is none).
exp-journal:
	$(PY) experiments/journal/run.py
	$(PY) experiments/journal/plot.py

# Root, on the working lab in sync with HEAD (after lab-deploy). 11 scenarios x 5 repeats, about 4 hours.
# Uses its own journal and reports in lab/logs/faults/. A trial: sudo make exp-faults ARGS="--repeats 1 ios:postcheck"
exp-faults: secrets-present
	-$(PY) experiments/faults/run.py $(ARGS)
	-$(PY) experiments/faults/plot.py
	chown -R $(LAB_OWNER): experiments/results experiments/figures $(LOGS)

# Root, working lab in sync with HEAD. 24 manual changes, each audited, undone and audited again: about 15 min.
# Uses its own journal and reports in lab/logs/drift-exp/. Only some changes: ARGS="core1" or ARGS="'sw1 VLAN'"
exp-drift: secrets-present
	-docker exec $(APPROLE) $(SRC) clab-agnoknot-agnoknot python /work/repo/experiments/drift/run.py $(ARGS) \
		> experiments/results/drift.csv
	-$(PY) experiments/drift/plot.py
	chown -R $(LAB_OWNER): experiments/results experiments/figures $(LOGS)

# Root, scale lab running (sudo make lab-down; sudo make lab-scale-up). N 10/25/50 x k 1/5/10/25/50 x 5 repeats,
# B and back to A each time: about 3 hours. Own journal in lab/logs/scale/.
# A trial: sudo make exp-deploy ARGS="--repeats 1 --n 10 --k 5"
exp-deploy: secrets-present
	-$(PY) experiments/deploy/run.py $(ARGS)
	-$(PY) experiments/deploy/plot.py
	chown -R $(LAB_OWNER): experiments/results experiments/figures $(LOGS)

# Without root, after test-lab and exp-faults: reads the journals and reports in lab/logs/ and lab/logs/faults/.
# SINCE leaves out older records (the runs of development): make exp-compat SINCE=2026-12-09
exp-compat:
	$(PY) experiments/compat/run.py $(if $(SINCE),--since $(SINCE))
	$(PY) experiments/compat/plot.py

# Root, on the working lab, after the other experiments: the scan covers the logs of a full cycle.
# A drift audit as scheduler gives a real operation whose token is followed in the audit log of Vault;
# tokens.py checks TTL, access and revocation for every role. TTL_WAIT=1 also lets a token expire (+16 min).
# Steps go on after a failure ('-') so that every result is written; read the output for errors.
# sudo make exp-security
exp-security: SINCE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
exp-security: secrets-present
	-$(MAKE) --no-print-directory lab-drift ROLE=scheduler
	-docker exec $(SRC) clab-agnoknot-agnoknot python /work/repo/experiments/security/tokens.py \
		$(if $(TTL_WAIT),--ttl-wait) > experiments/results/security_checks.csv
	-cat experiments/results/security_checks.csv
	-$(PY) experiments/security/audit.py $(LAB_SECRETS)/vault-data/audit.log --since $(SINCE)
	-$(PY) experiments/security/scan.py $(LAB_SECRETS)
	-$(PY) experiments/security/plot.py
	chown -R $(LAB_OWNER): experiments/results experiments/figures $(LOGS)
