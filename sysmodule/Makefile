KIPS := ldn_mitm
NROS := ldnmitm_config
DEBUG_SYSMODULES := nxdbg

SUBFOLDERS := Atmosphere-libs/libstratosphere $(KIPS) $(NROS) overlay $(DEBUG_SYSMODULES)

TOPTARGETS := all clean

OUTDIR		:=	out
SD_ROOT     :=  $(OUTDIR)/sd
NRO_DIR     :=  $(SD_ROOT)/switch/ldnmitm_config
TITLE_DIR   :=  $(SD_ROOT)/atmosphere/contents/4200000000000010
OVERLAY_DIR :=  $(SD_ROOT)/switch/.overlays
# Debug bridge, kept out of the normal install: out/nxdbg-sd/ (see tools/nxdbg)
DBG_DIR     :=  $(OUTDIR)/nxdbg-sd/atmosphere/contents/42000000000000DB

$(TOPTARGETS): PACK

$(SUBFOLDERS): | patch-libs
	$(MAKE) -C $@ $(MAKECMDGOALS)

# Fixes to the Atmosphere-libs submodule we cannot ship upstream from here.
# Applied once; a patch that is already in skips cleanly.
patch-libs:
	@ for p in $(sort $(wildcard patches/*.patch)); do \
	    if git -C Atmosphere-libs apply --check ../$$p 2>/dev/null; then \
	        git -C Atmosphere-libs apply ../$$p && echo "applied $$p"; \
	    elif git -C Atmosphere-libs apply --reverse --check ../$$p 2>/dev/null; then :; \
	    else echo "error: $$p does not apply to Atmosphere-libs" >&2; exit 1; fi; \
	done

$(KIPS): Atmosphere-libs/libstratosphere

#---------------------------------------------------------------------------------
PACK: $(SUBFOLDERS)
	@ mkdir -p $(NRO_DIR)
	@ mkdir -p $(TITLE_DIR)/flags
	@ mkdir -p $(OVERLAY_DIR)
	@ cp ldnmitm_config/ldnmitm_config.nro $(NRO_DIR)/ldnmitm_config.nro
	@ cp ldn_mitm/ldn_mitm.nsp $(TITLE_DIR)/exefs.nsp
	@ cp overlay/overlay.ovl $(OVERLAY_DIR)/ldnmitm_config.ovl
	@ cp ldn_mitm/res/toolbox.json $(TITLE_DIR)/toolbox.json
	@ touch $(TITLE_DIR)/flags/boot2.flag
	@ mkdir -p $(DBG_DIR)/flags
	@ cp nxdbg/nxdbg.nsp $(DBG_DIR)/exefs.nsp
	@ cp nxdbg/res/toolbox.json $(DBG_DIR)/toolbox.json
	@ touch $(DBG_DIR)/flags/boot2.flag
#---------------------------------------------------------------------------------

.PHONY: $(TOPTARGETS) $(SUBFOLDERS) patch-libs
