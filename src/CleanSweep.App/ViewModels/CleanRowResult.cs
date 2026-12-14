namespace CleanSweep.App.ViewModels;

/// <summary>
/// 一条条目在本次清理后的结果，列表行据此更新显示。
/// </summary>
/// <param name="Processed">引擎是否处理过这条；取消或出错导致没处理时为 false，行保持扫描时的显示。</param>
/// <param name="Complete">已全部清完，可以从列表移除。</param>
/// <param name="CleanedBytes">本次已移入隔离区（或直接释放）的字节数。</param>
/// <param name="RemainingBytes">清理后仍留在原处的字节数；null 表示无法确定（提权服务只返回逐项成败），不更新大小。</param>
/// <param name="RemainingCount">清理后仍留在原处的文件 / 目录 / 条目数。</param>
/// <param name="Reasons">没能清理的原因摘要；null 表示没有需要说明的原因。</param>
/// <param name="Cancelled">本次清理被用户取消。</param>
public sealed record CleanRowResult(bool Processed, bool Complete, long CleanedBytes, long? RemainingBytes,
    int RemainingCount, string? Reasons, bool Cancelled)
{
    /// <summary>没有处理（取消或异常）：保留扫描时的显示，只取消勾选。</summary>
    public static CleanRowResult NotProcessed { get; } = new(false, false, 0, null, 0, null, false);

    /// <summary>提权服务确认处理完成：服务不返回字节数，行直接移除。</summary>
    public static CleanRowResult ServiceDone { get; } = new(true, true, 0, null, 0, null, false);

    /// <summary>提权服务没有完全清理：重新扫描后查看剩余。</summary>
    public static CleanRowResult ServiceIncomplete { get; } = new(true, false, 0, null, 0, "由提权服务处理，未完全清理，请重新扫描确认剩余", false);
}
