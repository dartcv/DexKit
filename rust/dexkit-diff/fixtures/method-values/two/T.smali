.class public Ln/T;
.super Ljava/lang/Object;

.field public static f:I

.method public static poor()V
    .registers 1
    return-void
.end method

.method public static final synchronized rich()V
    .registers 2
    .annotation runtime Lm/V;
        v = "rich"
    .end annotation
    const-string v0, "method value"
    const/16 v0, 0x2a
    sget v1, Ln/T;->f:I
    sput v1, Ln/T;->f:I
    invoke-static {}, Ln/T;->poor()V
    return-void
.end method

.method public static caller()V
    .registers 1
    invoke-static {}, Ln/T;->rich()V
    return-void
.end method
