#!/usr/bin/env python3
"""
小米 12S（mayfly / SM8475 / PM8350B）全电量硬件真旁路供电内核补丁注入器 (v3)

目标文件: drivers/power/supply/power_supply_sysfs.c (GKI 内核核心, 编入 boot.img 的 Image)

=============================================================================
实测结论（Xiaomi 12S / mayfly / SM8475 / HyperOS OS3.0.3.0 / 5.10.236）
=============================================================================
在 56% ~ 63% 低电量（低于 ADSP 80% 夜间充电保护门槛）下逐项隔离实测：

  1. night_charging=1（56% SOC）:
     回读为 1 但 ADSP 保持 fcc_PdAuthClien=5000, 电池仍以 -752mA 充电（低电量无效）
  2. mtbf_current=1..200（57% SOC）:
     同时把 fcc 与 usb icl 一起限死, 导致 USB 断供、电池掉电（非旁路）
  3. charge_control_limit=15（57% SOC）:
     仅限 icl_thermal=500mA, 电池仍 -223mA 充电
  4. PM8350B SPMI 0-03 寄存器 0x2654 (SCPQ_CHGR_FAST_CHARGE_CURRENT_CFG, 50mA/步) = 0x00:
     - 59% SOC（5V/1A）待机:  batt = 0 mA, usb = 275mA @ 4.95V, 0x260c = 0x00
     - 59% SOC 单核负载:     batt = 0 mA, usb 自动升至 347mA @ 4.89V
     - 59% SOC 持续 65 秒:   跨 2 次 ADSP 30s 心跳全程 0mA, raw_soc/rm 纹丝不动
     - 63% SOC（5V/1.6A）4x 重载: batt = 0 mA, usb 自动升至 912mA @ 4.93V
     - 63% SOC 温控档位切换 (0->5->0): 0x2654 保持 0x00, batt = 0 mA
     - 恢复 0x2654 = 0x64:   立即恢复 -1421mA 正常充电

设计要点 (v3):
  1. 通过 GKI 内建 API（of_find_compatible_node + of_find_device_by_node +
     device_find_child + dev_get_regmap）直接拿到 PM8350B（0-03）的 regmap，
     无需 debugfs、无需 filp_open、无需替换 vendor_dlkm 驱动。
  2. 写入前强制校验 0x2604==0x02 && 0x2605==0x80（PM8350B SCPQ_CHGR 身份），
     防止在非 PM8350B 机型上误写寄存器；找不到 PM8350B 时优雅回退到 night_charging。
  3. 开启旁路时保存原 0x2654 值，写入 0x00 并立即回读校验；同时启动 2 秒轻量
     delayed_work 守护（微秒级 SPMI 读，防止插拔/JEITA 温区切换后被 ADSP 改写回非 0）。
  4. 顺带尽力写入 night_charging=1（高电量及快充场景下协同 ADSP 抑制电荷泵），
     关闭时同步清零 night_charging/restrict_chg 并恢复原 0x2654。
  5. STATUS 仅在旁路开启且底层实际为 Charging/Full 时改写为 "Not charging"，
     拔线后正常透传 "Discharging"；属性组仅挂载在 POWER_SUPPLY_TYPE_BATTERY 上。
"""

import sys
import os

target_file = "drivers/power/supply/power_supply_sysfs.c"

SENTINEL = "XM_BYPASS_V3_MARKER"

includes_block = r'''#include <linux/power_supply.h>
/* [XM_BYPASS_V3_MARKER] headers */
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>'''

header = r'''
/* ===== [XM_BYPASS_V3_MARKER] Xiaomi PM8350B full-SOC hardware bypass ===== */
#define XM_NIGHT_PATH			"/sys/class/qcom-battery/night_charging"
#define XM_RESTRICT_CHG_PATH		"/sys/class/qcom-battery/restrict_chg"

#define PM8350B_CHGR_PERPH_TYPE		0x2604
#define PM8350B_CHGR_PERPH_SUBTYPE	0x2605
#define PM8350B_CHGR_TYPE_VAL		0x02
#define PM8350B_CHGR_SUBTYPE_SCPQ	0x80
#define PM8350B_CHGR_FCC_CFG		0x2654
#define PM8350B_CHGR_FCC_DEFAULT	0x64	/* 5000 mA (50 mA/step) */
#define XM_BYPASS_GUARD_MS		2000

static DEFINE_MUTEX(g_bypass_lock);
static int g_battery_idle_state;
static unsigned int g_saved_fcc = PM8350B_CHGR_FCC_DEFAULT;
static struct regmap *g_pmic_regmap;

static int xm_sysfs_write_str(const char *path, const char *val)
{
	struct file *f;
	loff_t pos = 0;
	ssize_t ret;

	f = filp_open(path, O_WRONLY, 0);
	if (IS_ERR(f))
		return (int)PTR_ERR(f);

	ret = kernel_write(f, val, strlen(val), &pos);
	filp_close(f, NULL);

	return ret < 0 ? (int)ret : 0;
}

static int xm_sysfs_read_int(const char *path, int *out)
{
	struct file *f;
	loff_t pos = 0;
	char buf[24];
	ssize_t ret;
	int val;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return (int)PTR_ERR(f);

	memset(buf, 0, sizeof(buf));
	ret = kernel_read(f, buf, sizeof(buf) - 1, &pos);
	filp_close(f, NULL);

	if (ret <= 0)
		return ret < 0 ? (int)ret : -EIO;

	if (kstrtoint(buf, 10, &val))
		return -EINVAL;

	*out = val;
	return 0;
}

#if defined(CONFIG_OF) && defined(CONFIG_REGMAP)
static struct device *g_pmic_dev;

struct xm_pmic_match_ctx {
	struct device *pmic_dev;
	struct regmap *map;
};

static int xm_match_scpq_pmic(struct device *dev, void *data)
{
	struct xm_pmic_match_ctx *ctx = data;
	struct regmap *map;
	unsigned int type = 0, subtype = 0;

	map = dev_get_regmap(dev, NULL);
	if (!map)
		return 0;

	if (regmap_read(map, PM8350B_CHGR_PERPH_TYPE, &type) ||
	    regmap_read(map, PM8350B_CHGR_PERPH_SUBTYPE, &subtype))
		return 0;

	if (type == PM8350B_CHGR_TYPE_VAL &&
	    subtype == PM8350B_CHGR_SUBTYPE_SCPQ) {
		ctx->map = map;
		return 1;
	}

	return 0;
}

static int xm_match_spmi_bus(struct device *dev, void *data)
{
	struct xm_pmic_match_ctx *ctx = data;
	struct device *pmic_dev;

	if (strncmp(dev_name(dev), "spmi-", 5) != 0)
		return 0;

	pmic_dev = device_find_child(dev, ctx, xm_match_scpq_pmic);
	if (pmic_dev) {
		ctx->pmic_dev = pmic_dev;
		return 1;
	}

	return 0;
}

/* 调用方必须持有 g_bypass_lock */
static struct regmap *xm_get_pm8350b_regmap(void)
{
	struct device_node *np;

	if (g_pmic_regmap)
		return g_pmic_regmap;

	for_each_compatible_node(np, NULL, "qcom,spmi-pmic-arb") {
		struct platform_device *pdev;
		struct device *ctrl_dev;
		struct xm_pmic_match_ctx ctx = { 0 };

		pdev = of_find_device_by_node(np);
		if (!pdev)
			continue;

		ctrl_dev = device_find_child(&pdev->dev, &ctx, xm_match_spmi_bus);
		put_device(&pdev->dev);
		if (ctrl_dev) {
			put_device(ctrl_dev);
			of_node_put(np);
			g_pmic_dev = ctx.pmic_dev;
			g_pmic_regmap = ctx.map;
			pr_info("battery_idle: bound PM8350B SCPQ_CHGR regmap on %s\n",
				dev_name(g_pmic_dev));
			return g_pmic_regmap;
		}
	}

	return NULL;
}
#else
static struct regmap *xm_get_pm8350b_regmap(void)
{
	return NULL;
}
#endif

static void xm_bypass_guard_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(g_bypass_guard_work, xm_bypass_guard_fn);

static void xm_bypass_guard_fn(struct work_struct *work)
{
	unsigned int cur = 0;
	int rc;

	mutex_lock(&g_bypass_lock);
	if (!READ_ONCE(g_battery_idle_state) || !g_pmic_regmap) {
		mutex_unlock(&g_bypass_lock);
		return;
	}

	rc = regmap_read(g_pmic_regmap, PM8350B_CHGR_FCC_CFG, &cur);
	if (!rc && cur != 0) {
		g_saved_fcc = cur;
		rc = regmap_write(g_pmic_regmap, PM8350B_CHGR_FCC_CFG, 0x00);
		if (!rc)
			pr_info("battery_idle: re-clamped PM8350B FCC 0x2654 (ADSP wrote 0x%02x)\n",
				cur);
		else
			pr_err("battery_idle: re-clamp 0x2654 failed (%d)\n", rc);
	}

	schedule_delayed_work(&g_bypass_guard_work,
			      msecs_to_jiffies(XM_BYPASS_GUARD_MS));
	mutex_unlock(&g_bypass_lock);
}

/* 回退通道：非 PM8350B 设备仍使用 night_charging + 回读校验 */
static int xm_night_fallback_apply(int enable)
{
	int rc, val = -1;

	rc = xm_sysfs_write_str(XM_NIGHT_PATH, enable ? "1\n" : "0\n");
	if (rc)
		return rc;

	rc = xm_sysfs_read_int(XM_NIGHT_PATH, &val);
	if (rc)
		return rc;

	if (val != (enable ? 1 : 0))
		return -EIO;

	if (!enable)
		xm_sysfs_write_str(XM_RESTRICT_CHG_PATH, "0\n");

	return 0;
}

/* 调用方必须持有 g_bypass_lock */
static int xm_pm8350b_bypass_enable(struct regmap *map)
{
	unsigned int cur = 0, rb = 0xff;
	int rc;

	/* 顺带协同通知 ADSP（高电量 / 快充场景辅助抑制电荷泵，失败不影响硬件直写） */
	xm_sysfs_write_str(XM_NIGHT_PATH, "1\n");

	rc = regmap_read(map, PM8350B_CHGR_FCC_CFG, &cur);
	if (rc) {
		pr_err("battery_idle: read 0x2654 failed (%d)\n", rc);
		return rc;
	}

	if (!READ_ONCE(g_battery_idle_state)) {
		if (cur > 0)
			g_saved_fcc = cur;
		else if (!g_saved_fcc)
			g_saved_fcc = PM8350B_CHGR_FCC_DEFAULT;
	}

	rc = regmap_write(map, PM8350B_CHGR_FCC_CFG, 0x00);
	if (rc) {
		pr_err("battery_idle: write 0x2654=0x00 failed (%d)\n", rc);
		return rc;
	}

	rc = regmap_read(map, PM8350B_CHGR_FCC_CFG, &rb);
	if (rc || rb != 0x00) {
		pr_err("battery_idle: 0x2654 readback mismatch (rc=%d val=0x%02x)\n",
		       rc, rb);
		return rc ? rc : -EIO;
	}

	pr_info("battery_idle: PM8350B full-SOC bypass ENABLED (0x2654: 0x%02x -> 0x00)\n",
		g_saved_fcc);
	return 0;
}

/* 调用方必须持有 g_bypass_lock */
static int xm_pm8350b_bypass_disable(struct regmap *map)
{
	unsigned int target = g_saved_fcc ? g_saved_fcc : PM8350B_CHGR_FCC_DEFAULT;
	int rc;

	xm_sysfs_write_str(XM_NIGHT_PATH, "0\n");
	xm_sysfs_write_str(XM_RESTRICT_CHG_PATH, "0\n");

	rc = regmap_write(map, PM8350B_CHGR_FCC_CFG, target);
	if (rc) {
		pr_err("battery_idle: restore 0x2654=0x%02x failed (%d)\n",
		       target, rc);
		return rc;
	}

	pr_info("battery_idle: PM8350B full-SOC bypass DISABLED (0x2654 -> 0x%02x)\n",
		target);
	return 0;
}

static ssize_t battery_idle_show(struct device *dev,
				 struct device_attribute *attr,
				 char *buf)
{
	return sprintf(buf, "%d\n", READ_ONCE(g_battery_idle_state));
}

static ssize_t battery_idle_store(struct device *dev,
				  struct device_attribute *attr,
				  const char *buf, size_t count)
{
	struct power_supply *psy = dev_get_drvdata(dev);
	struct regmap *map;
	int val, rc = 0;

	if (kstrtoint(buf, 10, &val) < 0)
		return -EINVAL;

	if (!psy || !psy->desc || psy->desc->type != POWER_SUPPLY_TYPE_BATTERY)
		return count;

	val = !!val;

	if (val) {
		mutex_lock(&g_bypass_lock);
		map = xm_get_pm8350b_regmap();
		if (map)
			rc = xm_pm8350b_bypass_enable(map);
		else
			rc = xm_night_fallback_apply(1);

		if (rc < 0) {
			WRITE_ONCE(g_battery_idle_state, 0);
			mutex_unlock(&g_bypass_lock);
			return rc;
		}

		WRITE_ONCE(g_battery_idle_state, 1);
		if (map)
			mod_delayed_work(system_wq, &g_bypass_guard_work,
					 msecs_to_jiffies(XM_BYPASS_GUARD_MS));
		mutex_unlock(&g_bypass_lock);
	} else {
		mutex_lock(&g_bypass_lock);
		WRITE_ONCE(g_battery_idle_state, 0);
		mutex_unlock(&g_bypass_lock);

		/* 在锁外同步取消守护任务，避免与 guard_fn 产生死锁 */
		cancel_delayed_work_sync(&g_bypass_guard_work);

		mutex_lock(&g_bypass_lock);
		if (!READ_ONCE(g_battery_idle_state)) {
			map = xm_get_pm8350b_regmap();
			if (map)
				rc = xm_pm8350b_bypass_disable(map);
			else
				rc = xm_night_fallback_apply(0);
		}
		mutex_unlock(&g_bypass_lock);

		if (rc < 0)
			return rc;
	}

	power_supply_changed(psy);
	return count;
}

/* ACC 用 charging_enabled（1=允许充电 / 0=禁止充电），语义与 battery_idle 相反 */
static ssize_t charging_enabled_show(struct device *dev,
				     struct device_attribute *attr,
				     char *buf)
{
	return sprintf(buf, "%d\n", !READ_ONCE(g_battery_idle_state));
}

static ssize_t charging_enabled_store(struct device *dev,
				      struct device_attribute *attr,
				      const char *buf, size_t count)
{
	int val;

	if (kstrtoint(buf, 10, &val) < 0)
		return -EINVAL;

	return battery_idle_store(dev, attr, val ? "0" : "1", count);
}

static DEVICE_ATTR_RW(battery_idle);
static DEVICE_ATTR_RW(charging_enabled);

static struct attribute *battery_idle_attrs[] = {
	&dev_attr_battery_idle.attr,
	&dev_attr_charging_enabled.attr,
	NULL,
};

static umode_t battery_idle_attr_visible(struct kobject *kobj,
					 struct attribute *attr, int n)
{
	struct device *dev = kobj_to_dev(kobj);
	struct power_supply *psy = dev_get_drvdata(dev);

	if (!psy || !psy->desc || psy->desc->type != POWER_SUPPLY_TYPE_BATTERY)
		return 0;

	return attr->mode;
}

static const struct attribute_group battery_idle_attr_group = {
	.attrs = battery_idle_attrs,
	.is_visible = battery_idle_attr_visible,
};
/* ===== end [XM_BYPASS_V3_MARKER] ===== */
'''

status_block = '''	/*
	 * 旁路激活且外接充电器仍在位（底层上报 Charging/Full）时，向用户态报告
	 * "Not charging"，供 ACC/Scene 识别 battIdleMode；拔线后（Discharging）
	 * 正常透传真值，不误报。
	 */
	if (READ_ONCE(g_battery_idle_state) && psy && psy->desc &&
	    psy->desc->type == POWER_SUPPLY_TYPE_BATTERY &&
	    psp == POWER_SUPPLY_PROP_STATUS) {
		if (!power_supply_get_property(psy, psp, &value) &&
		    (value.intval == POWER_SUPPLY_STATUS_CHARGING ||
		     value.intval == POWER_SUPPLY_STATUS_FULL))
			return sprintf(buf, "Not charging\\n");
	}

	if (psp == POWER_SUPPLY_PROP_TYPE) {'''


def main():
    if not os.path.exists(target_file):
        print(f"Error: {target_file} not found in {os.getcwd()}")
        sys.exit(1)

    with open(target_file, "r") as f:
        content = f.read()

    if SENTINEL in content:
        print(f"Already patched ({SENTINEL} present), skipping.")
        return

    # --- 1. 顶部插入头文件 ---
    marker_inc = '#include <linux/power_supply.h>'
    assert marker_inc in content, "Marker #include <linux/power_supply.h> not found!"
    content = content.replace(marker_inc, includes_block, 1)

    # --- 2. 注入核心实现 ---
    marker_show = 'static ssize_t power_supply_show_property('
    assert marker_show in content, "Marker show_property not found!"
    content = content.replace(marker_show, header + '\n' + marker_show, 1)

    # --- 3. STATUS 伪装（仅插电时改写 Charging/Full -> Not charging） ---
    marker_type = 'if (psp == POWER_SUPPLY_PROP_TYPE) {'
    assert content.count(marker_type) == 1, "Marker TYPE not unique!"
    content = content.replace(marker_type, status_block, 1)

    # --- 4. 注册属性组 ---
    marker_group = '''static const struct attribute_group *power_supply_attr_groups[] = {
	&power_supply_attr_group,
	NULL,
};'''
    assert marker_group in content, "Marker attribute_groups not found!"
    content = content.replace(
        marker_group,
        '''static const struct attribute_group *power_supply_attr_groups[] = {
	&power_supply_attr_group,
	&battery_idle_attr_group,
	NULL,
};''', 1)

    with open(target_file, "w") as f:
        f.write(content)

    print(f"[OK] Xiaomi PM8350B full-SOC hardware bypass (v3) injected into {target_file}")
    print("     - primary      : PM8350B SPMI 0x2654=0x00 (verified 0x2604==0x02, 0x2605==0x80)")
    print("     - guard        : 2s lightweight regmap delayed_work (re-clamps on ADSP rewrite)")
    print("     - fallback     : night_charging + readback guard on non-PM8350B devices")
    print("     - status       : Charging/Full -> Not charging only while plugged in")
    print("     - attr scope   : POWER_SUPPLY_TYPE_BATTERY only")


if __name__ == "__main__":
    main()
