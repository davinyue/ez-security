package org.rdlinux.ezsecurity.oauth2.accesstoken;

public class AccessTokenRequestScheme {
    public static final AccessTokenRequestScheme GET = new AccessTokenRequestScheme("GET", false);
    public static final AccessTokenRequestScheme POST = new AccessTokenRequestScheme("POST", true);
    public static final AccessTokenRequestScheme PUT = new AccessTokenRequestScheme("PUT", true);
    public static final AccessTokenRequestScheme HEAD = new AccessTokenRequestScheme("HEAD", false);
    public static final AccessTokenRequestScheme OPTIONS = new AccessTokenRequestScheme("OPTIONS", false);
    public static final AccessTokenRequestScheme TRACE = new AccessTokenRequestScheme("TRACE", false);
    public static final AccessTokenRequestScheme PATCH = new AccessTokenRequestScheme("PATCH", true);
    private final boolean requiresBody;
    private final boolean useFormData;
    private final String method;

    public AccessTokenRequestScheme(String method, boolean requiresBody) {
        this(method, requiresBody, false);
    }

    public AccessTokenRequestScheme(String method, boolean requiresBody, boolean useFormData) {
        if (!requiresBody && useFormData) {
            throw new IllegalArgumentException();
        }
        this.requiresBody = requiresBody;
        this.useFormData = useFormData;
        this.method = method;
    }

    public boolean isRequiresBody() {
        return this.requiresBody;
    }

    public boolean isUseFormData() {
        return this.useFormData;
    }

    public String getMethod() {
        return this.method;
    }
}
