const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

initializeApp();
const REGION = "asia-south1";

function requireAdmin(request) {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Please sign in first.");
  }
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Admin access required.");
  }
}

exports.listUsers = onCall({ region: REGION }, async (request) => {
  requireAdmin(request);
  const pageToken = request.data?.pageToken || undefined;
  const result = await getAuth().listUsers(100, pageToken);
  return {
    users: result.users.map((user) => ({
      uid: user.uid,
      email: user.email || "",
      displayName: user.displayName || "",
      disabled: user.disabled,
      role: user.customClaims?.admin === true ? "Admin" : "User",
      createdAt: user.metadata.creationTime || ""
    })),
    nextPageToken: result.pageToken || null
  };
});

exports.createPanelUser = onCall({ region: REGION }, async (request) => {
  requireAdmin(request);
  const email = String(request.data?.email || "").trim().toLowerCase();
  const password = String(request.data?.password || "");
  const displayName = String(request.data?.displayName || "").trim();

  if (!email || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) {
    throw new HttpsError("invalid-argument", "Enter a valid email address.");
  }
  if (password.length < 6) {
    throw new HttpsError("invalid-argument", "Password must be at least 6 characters.");
  }

  let user;
  try {
    user = await getAuth().createUser({ email, password, displayName: displayName || undefined, disabled: false });
    await getAuth().setCustomUserClaims(user.uid, { admin: false });
    await getFirestore().collection("users").doc(user.uid).set({
      uid: user.uid,
      email,
      displayName,
      role: "User",
      status: "Active",
      createdAt: FieldValue.serverTimestamp()
    });
  } catch (error) {
    if (user?.uid) await getAuth().deleteUser(user.uid).catch(() => {});
    if (error instanceof HttpsError) throw error;
    throw new HttpsError("internal", error.message || "Could not create user.");
  }
  return { uid: user.uid, email: user.email, role: "User" };
});

exports.setPanelUserStatus = onCall({ region: REGION }, async (request) => {
  requireAdmin(request);
  const uid = String(request.data?.uid || "");
  const disabled = request.data?.disabled;
  if (!uid || typeof disabled !== "boolean") {
    throw new HttpsError("invalid-argument", "A user UID and status are required.");
  }
  if (uid === request.auth.uid) {
    throw new HttpsError("failed-precondition", "You cannot disable your own admin account.");
  }
  await getAuth().updateUser(uid, { disabled });
  await getFirestore().collection("users").doc(uid).set({
    status: disabled ? "Blocked" : "Active",
    updatedAt: FieldValue.serverTimestamp()
  }, { merge: true });
  return { uid, status: disabled ? "Blocked" : "Active" };
});

exports.setPanelUserRole = onCall({ region: REGION }, async (request) => {
  requireAdmin(request);
  const uid = String(request.data?.uid || "");
  const role = String(request.data?.role || "");
  if (!uid || !["Admin", "User"].includes(role)) {
    throw new HttpsError("invalid-argument", "Choose Admin or User.");
  }
  if (uid === request.auth.uid) {
    throw new HttpsError("failed-precondition", "You cannot change your own role.");
  }
  const user = await getAuth().getUser(uid);
  await getAuth().setCustomUserClaims(uid, {
    ...(user.customClaims || {}),
    admin: role === "Admin"
  });
  await getFirestore().collection("users").doc(uid).set({
    role,
    updatedAt: FieldValue.serverTimestamp()
  }, { merge: true });
  return { uid, role };
});
