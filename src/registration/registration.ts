import { RegisterBody } from "../validation";

export function parseRegistrationInput(input: unknown) {
  const parsed = RegisterBody.safeParse(input);
  if (!parsed.success) return parsed;

  // Administrative accounts are provisioned only through the controlled internal process.
  // Public signup may select only customer or professional, never admin.
  if ((parsed.data as { role?: string }).role === "admin") {
    return {
      success: false as const,
      error: {
        issues: [{ path: ["role"], message: "Administrative accounts cannot be created through public registration" }],
      },
    };
  }

  if (parsed.data.role === "professional" && !parsed.data.professionalDetails) {
    return { success: false as const, error: { issues: [{ path: ["professionalDetails"], message: "Professional details are required for professional registration" }] } };
  }
  if (parsed.data.role !== "professional" && parsed.data.professionalDetails) {
    return { success: false as const, error: { issues: [{ path: ["professionalDetails"], message: "Professional details are only valid for professional registration" }] } };
  }
  return parsed;
}
