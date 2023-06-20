package org.rdlinux.ezsecurity.oauth2.profile;

public class ProfileRequestScheme {
    public static final ProfileRequestScheme URL = new ProfileRequestScheme("access_token", false);
    public static final ProfileRequestScheme HEAD = new ProfileRequestScheme("Authorization", true);

    private final String paramName;
    private final boolean inHeader;

    public ProfileRequestScheme(String paramName, boolean inHeader) {
        this.paramName = paramName;
        this.inHeader = inHeader;
    }

    public boolean isInHeader() {
        return this.inHeader;
    }

    public String getParamName() {
        return this.paramName;
    }
}
