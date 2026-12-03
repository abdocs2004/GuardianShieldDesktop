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
            "This installs the Windows service, applies DNS / Hosts / browser policies and turns on anti-tamper.\n\nAfter this, shortening the browser lockout cooldown takes 24 hours of powered-on time. Uninstalling, pausing, and removing keywords remain immediate.\n\nContinue?",
            "سيتم تثبيت خدمة ويندوز وتطبيق سياسات DNS وملف Hosts والمتصفحات وتفعيل الحماية من العبث.\n\nبعد ذلك، يستغرق تقليل مدة حظر المتصفح 24 ساعة من وقت تشغيل الجهاز، بينما يبقى إلغاء التثبيت والإيقاف المؤقت وحذف الكلمات فوريًا.\n\nهل تريد المتابعة؟"),
        ["kw_header"] = ("Add custom keywords (applied immediately)", "إضافة كلمات مخصصة (تُطبَّق فورًا)"),
        ["kw_add"] = ("Add", "إضافة"),
        ["kw_hint"] = ("Adding or removing a custom keyword takes effect immediately.", "تتم إضافة الكلمات المخصصة أو حذفها فورًا."),
        ["kw_added"] = ("Keyword added.", "تمت إضافة الكلمة."),
        ["tl_header"] = ("Protection controls & 24-hour cooldown lock", "إعدادات الحماية والقفل الزمني لتقليل الحظر (24 ساعة)"),
        ["tl_pause"] = ("Pause protection (30 min)", "إيقاف الحماية مؤقتًا (30 دقيقة)"),
        ["tl_uninstall"] = ("Uninstall", "إلغاء التثبيت"),
        ["tl_actions_hint"] = (
            "Pause and Uninstall execute immediately with no wait time. The 24-hour time-lock applies only when decreasing the browser lockout cooldown while locked.",
            "يُنفَّذ الإيقاف المؤقت وإلغاء التثبيت فورًا بدون انتظار. يقتصر القفل الزمني (24 ساعة) فقط على تقليل مدة حظر المتصفح أثناء تفعيل القفل."),
        ["tl_lockout_label"] = ("Browser lockout (min 5 min):", "مدة حظر المتصفح (الحد الأدنى 5 دقائق):"),
        ["tl_lockout_set"] = ("Save", "حفظ"),
        ["tl_lockout_preset"] = ("{0} min", "{0} دقيقة"),
        ["tl_lockout_hint"] = (
            "Default: 5 min (minimum 5 min, max 1440 min). Increasing takes effect immediately; decreasing requires a 24-hour request when locked.",
            "الافتراضي: 5 دقائق (الحد الأدنى 5 دقائق، الأقصى 1440 دقيقة). الزيادة تُطبَّق فورًا؛ أما التقليل فيتطلب طلبًا مدته 24 ساعة عند القفل."),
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
        ["msg_invalid_lockout"] = ("Browser lockout must be between {0} and {1} minutes.", "يجب أن تكون مدة حظر المتصفح بين {0} و{1} دقيقة."),
        ["msg_not_ready"] = ("This request is not ready yet.", "هذا الطلب ليس جاهزًا بعد."),
        ["uninstall_confirm"] = (
            "Uninstall GuardianShield immediately? This will stop the service, remove all DNS/Hosts/browser locks, and exit.",
            "هل تريد إلغاء تثبيت GuardianShield فورًا؟ سيتم إيقاف الخدمة وإزالة جميع قيود DNS وملف Hosts والمتصفحات ثم الخروج."),
        ["uninstall_busy"] = ("Uninstalling...", "جارٍ إلغاء التثبيت..."),
        ["uninstall_done"] = ("GuardianShield has been uninstalled.", "تم إلغاء تثبيت GuardianShield بنجاح."),
        ["tamper_header"] = ("Tamper log", "سجل محاولات العبث"),
        ["tamper_none"] = ("No tamper events recorded.", "لا توجد محاولات عبث مسجّلة."),
        ["tray_show"] = ("Open GuardianShield", "فتح GuardianShield"),
        ["tray_exit"] = ("Exit", "خروج"),
        ["tray_locked"] = ("Protection is active. Use Uninstall in the main window to remove and exit.", "الحماية نشطة. استخدم زر إلغاء التثبيت في النافذة الرئيسية للإزالة والخروج."),
        ["tray_hidden"] = ("GuardianShield keeps running in the system tray.", "يستمر GuardianShield في العمل من منطقة الإشعارات."),
        ["bal_killed"] = ("Browser closed. Lockout: {0} min.", "تم إغلاق المتصفح. مدة الحظر: {0} دقيقة.")
    };

    public static string T(string key) =>
        Table.TryGetValue(key, out var value) ? (Arabic ? value.Ar : value.En) : key;

    public static string F(string key, params object[] args) => string.Format(T(key), args);
}
