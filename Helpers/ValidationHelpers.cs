using System;
using System.Linq;
using System.Collections.Generic;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace SafeVaultApi.Helpers
{
    public static class ValidationHelpers
    {
        // Step 1: Input Validation (Allow-list approach)
        public static bool IsValidInput(string input, string allowedSpecialCharacters = "", int maxLength = 1024)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            if (maxLength <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxLength), "maxLength debe ser mayor que 0.");

            if (input.Length > maxLength)
                return false;

            input = input.Normalize(System.Text.NormalizationForm.FormC);

            var allowed = new HashSet<char>(allowedSpecialCharacters);
            foreach (var c in input)
            {
                if (!char.IsLetterOrDigit(c) && !allowed.Contains(c))
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Comprueba si una entrada es segura frente a vectores XSS básicos.
        /// Devuelve true si la entrada parece segura, false si detecta patrones peligrosos.
        /// Nota: Es una comprobación simple y no sustituye una política de escape/encoding al renderizar.
        /// </summary>
        public static bool IsValidXSSInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            var normalized = input.Normalize(System.Text.NormalizationForm.FormC).ToLowerInvariant();

            // Detect simple script tags or javascript: URIs
            if (normalized.Contains("<script") || normalized.Contains("</script") || normalized.Contains("javascript:") )
                return false;

            // Detect inline event handlers like onerror=, onclick=, etc.
            if (Regex.IsMatch(normalized, @"on\w+\s*=") )
                return false;

            // If any angle brackets remain, consider it suspicious
            if (normalized.Contains("<") || normalized.Contains(">"))
                return false;

            return true;
        }
    }
}