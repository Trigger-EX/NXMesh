/* Lets lwfinger/rtw88 build on kernels older than 6.12 (Raspberry Pi OS
 * Bullseye ships 6.1): ieee80211_purge_tx_queue() arrived in 6.12. Passed to
 * the build with KCFLAGS="-include .../compat61.h". */
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
#include <net/mac80211.h>
static inline void rtw_compat_purge_tx_queue(struct ieee80211_hw *hw, struct sk_buff_head *skbs)
{
	struct sk_buff *skb;

	while ((skb = skb_dequeue(skbs)))
		ieee80211_free_txskb(hw, skb);
}
#define ieee80211_purge_tx_queue rtw_compat_purge_tx_queue
#endif
