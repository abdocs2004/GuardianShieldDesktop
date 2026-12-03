using System.Collections.Generic;

namespace GuardianShieldDesktop.UI;

public static class Localizer
{
    public static bool Arabic { get; set; }

    private static readonly Dictionary<string, (string En, string Ar)> Table = new()
    {
        ["subtitle"] = ("Offline browser guardian - reacts before you press Enter", "حارس المتصفح بدون إنترنت - يتحرك قبل أن تضغط Enter"),
        ["lang_button"] = ("العربية", "English"),
        ["status_header"] = ("Live protection status", "حالة الحماية المباشرة"),
        ["shield"] = ("Browser shield", "درع المتصفح"),
        ["dns"] = ("DNS / SafeSearch lock", "قفل DNS والبحث الآمن"),
        ["watchdog"] = ("Watchdog", "الحارس (Watchdog)"),
        ["streak"] = ("Recovery streak", "سلسلة التعافي"),
        ["v_active"] = ("Active", "نشط"),
        ["v_paused"] = ("Paused", "متوقف مؤقتًا"),
        ["v_hookfail"] = ("Keyboard hook unavailable", "خطاف لوحة المفاتيح غير متاح"),
        ["v_lockedout"] = ("Browser locked out - {0}", "المتصفح محظور - {0}"),
        ["v_ok"] = ("Locked", "مقفل"),
        ["v_partial"] = ("Partially applied", "مطبّق جزئيًا"),
        ["v_off"] = ("Not applied", "غير مطبّق"),
        ["v_wd_ok"] = ("Service + watchdog running", "الخدمة والحارس يعملان"),
        ["v_wd_partial"] = ("Service or watchdog missing", "الخدمة أو الحارس غير موجود"),
        ["v_wd_off"] = ("Not installed", "غير مثبّت"),
        ["v_days"] = ("{0} day(s)", "{0} يوم"),
        ["install"] = ("Install & Lock Full Protection", "تثبيت وقفل الحماية الكاملة"),
        ["install_busy"] = ("Installing...", "جارٍ التثبيت..."),
        ["install_locked"] = ("Protection is installed and locked", "الحماية مثبّتة ومقفلة"),
        ["install_done"] = ("Protection installed and locked.", "تم تثبيت الحماية وقفلها."),
        ["install_failed"] = ("Installation finished with errors:", "انتهى التثبيت مع وجود أخطاء:"),
        ["install_confirm"] = (
            "This installs the Windows service, applies DNS / Hosts / browser policies and turns on anti-tamper.\n\nAfter this, any weakening (removing a keyword, pausing, shortening the lockout, uninstalling) takes 24 hours of powered-on time.\n\nContinue?",
            "سيتم تثبيت خدمة ويندوز وتطبيق سياسات DNS وملف Hosts والمتصفحات وتفعيل الحماية من العبث.\n\nبعد ذلك، أي تخفيف للحماية (حذف كلمة، إيقاف مؤقت، تقصير مدة الحظر، إلغاء التثبيت) يستغرق 24 ساعة من وقت تشغيل الجهاز.\n\nهل تريد المتابعة؟"),
        ["kw_header"] = ("Add custom keywords (applied immediately)", "إضافة كلمات مخصصة (تُطبَّق فورًا)"),
        ["kw_add"] = ("Add", "إضافة"),
        ["kw_hint"] = ("Adding is instant. Removing a keyword needs a 24-hour request (use the button next to it).", "الإضافة فورية. حذف الكلمة يحتاج طلبًا مدته 24 ساعة (استخدم الزر بجانبها)."),
        ["kw_added"] = ("Keyword added.", "تمت إضافة الكلمة."),
        ["tl_header"] = ("24-hour time-lock manager", "مدير القفل الزمني (24 ساعة)"),
        ["tl_pause"] = ("Request pause (30 min)", "طلب إيقاف مؤقت (30 دقيقة)"),
        ["tl_uninstall"] = ("Request uninstall", "طلب إلغاء التثبيت"),
        ["tl_lockout_label"] = ("Browser lockout (minutes):", "مدة حظر المتصفح (بالدقائق):"),
        ["tl_lockout_set"] = ("Save", "حفظ"),
        ["tl_none"] = ("No pending requests.", "لا توجد طلبات معلّقة."),
        ["st_waiting"] = ("Unlocks in {0}", "يُفتح بعد {0}"),
        ["st_ready"] = ("Ready to apply - expires in {0}", "جاهز للتنفيذ - تنتهي صلاحيته بعد {0}"),
        ["st_expired"] = ("Expired", "انتهت الصلاحية"),
        ["apply"] = ("Apply", "تنفيذ"),
        ["cancel"] = ("Cancel", "إلغاء"),
        ["act_remove"] = ("Remove keyword \"{0}\"", "حذف الكلمة \"{0}\""),
        ["act_pause"] = ("Pause protection ({0} min)", "إيقاف الحماية مؤقتًا ({0} دقيقة)"),
        ["act_lockout"] = ("Set browser lockout to {0} min", "ضبط مدة الحظر على {0} دقيقة"),
        ["act_uninstall"] = ("Uninstall GuardianShield", "إلغاء تثبيت GuardianShield"),
        ["msg_created"] = ("Request created. It unlocks after 24 hours of powered-on time.", "تم إنشاء الطلب. يُفتح بعد 24 ساعة من وقت تشغيل الجهاز."),
        ["msg_applied"] = ("Done.", "تم."),
        ["msg_already"] = ("A matching request is already pending.", "يوجد طلب مطابق قيد الانتظار."),
        ["msg_invalid"] = ("Invalid input.", "إدخال غير صالح."),
        ["msg_not_ready"] = ("This request is not ready yet.", "هذا الطلب ليس جاهزًا بعد."),
        ["uninstall_confirm"] = ("Request uninstall? It can only be applied after 24 hours.", "طلب إلغاء التثبيت؟ لا يمكن تنفيذه إلا بعد 24 ساعة."),
        ["tamper_header"] = ("Tamper log", "سجل محاولات العبث"),
        ["tamper_none"] = ("No tamper events recorded.", "لا توجد محاولات عبث مسجّلة."),
        ["tray_show"] = ("Open GuardianShield", "فتح GuardianShield"),
        ["tray_exit"] = ("Exit", "خروج"),
        ["tray_locked"] = ("Protection is locked. Exiting requires the 24-hour time-lock.", "الحماية مقفلة. الخروج يتطلب القفل الزمني (24 ساعة)."),
        ["tray_hidden"] = ("GuardianShield keeps running in the system tray.", "يستمر GuardianShield في العمل من منطقة الإشعارات."),
        ["bal_killed"] = ("Browser closed. Lockout: {0} min.", "تم إغلاق المتصفح. مدة الحظر: {0} دقيقة.")
    };

    public static string T(string key) =>
        Table.TryGetValue(key, out var value) ? (Arabic ? value.Ar : value.En) : key;

    public static string F(string key, params object[] args) => string.Format(T(key), args);
}
