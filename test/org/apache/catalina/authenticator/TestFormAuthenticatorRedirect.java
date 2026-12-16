/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The saved request URL used for the post-login redirect must never be a
 * protocol relative URL (CVE-2023-41080).
 */
public class TestFormAuthenticatorRedirect {

    @Test
    public void testDoubleSlash() {
        Assert.assertEquals("/evil.example/", savedRequestURL("//evil.example/", null));
    }

    @Test
    public void testManySlashesWithQuery() {
        Assert.assertEquals("/evil.example/?a=b", savedRequestURL("////evil.example/", "a=b"));
    }

    @Test
    public void testSlashBackslash() {
        Assert.assertEquals("/evil.example/", savedRequestURL("/\\evil.example/", null));
    }

    @Test
    public void testBackslashSlash() {
        Assert.assertEquals("/evil.example/", savedRequestURL("\\/evil.example/", null));
    }

    @Test
    public void testNormalPathUnchanged() {
        Assert.assertEquals("/app/page?x=1", savedRequestURL("/app/page", "x=1"));
    }


    private static String savedRequestURL(String uri, String query) {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(uri);
        saved.setQueryString(query);
        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);
        return new FormAuthenticator().savedRequestURL(session);
    }
}
