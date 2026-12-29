# Define variables

SCRIPT_ISO    := forgeIso64.sh

DIR_ISO_64     := iso

BUILD_DIR_ISO_64    := ./iso/debian-live-build ./iso/debian-live-build-no-avast

# Use sudo automatically when not already running as root
SUDO := $(if $(filter 0,$(shell id -u)),,sudo)

.PHONY: all no-avast all-iso clean help
# Une seule construction live-build à la fois, même avec « make -j »
.NOTPARALLEL:

# Avec Avast (usage propre, sous licence)
all:
	cd $(DIR_ISO_64) && $(SUDO) env WITH_AVAST=1 bash $(SCRIPT_ISO)

# Sans Avast (distribuable)
no-avast:
	cd $(DIR_ISO_64) && $(SUDO) env WITH_AVAST=0 bash $(SCRIPT_ISO)

all-iso: all no-avast

clean:
	$(SUDO) rm -rf $(BUILD_DIR_ISO_64)

help:
	@echo "make           ISO avec Avast (ne pas redistribuer)"
	@echo "make no-avast  ISO sans Avast (distribuable)"
	@echo "make all-iso   les deux ISO"
	@echo "make clean     supprime les dossiers de construction"

.DEFAULT:
	@echo "Commande inconnue : '$@'"
	@$(MAKE) help
	@false