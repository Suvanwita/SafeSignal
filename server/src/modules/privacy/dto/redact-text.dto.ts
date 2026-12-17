import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ArrayUnique,
  IsArray,
  IsEnum,
  IsNotEmpty,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  Validate,
  ValidatorConstraint,
  type ValidatorConstraintInterface,
} from 'class-validator';
import { MAX_PRIVACY_TEXT_LENGTH } from './scan-text.dto';
import {
  ConfidenceLevel,
  RedactionStrategy,
  SensitiveCategory,
} from './sensitive-category.enum';

const ALLOWED_SENSITIVE_CATEGORIES = new Set<string>(
  Object.values(SensitiveCategory),
);
const FORBIDDEN_OBJECT_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

@ValidatorConstraint({ name: 'isValidCategoryPlaceholderMap', async: false })
class IsValidCategoryPlaceholderMap implements ValidatorConstraintInterface {
  validate(value: unknown): boolean {
    if (value === undefined) return true;
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return false;
    }

    for (const [key, placeholder] of Object.entries(
      value as Record<string, unknown>,
    )) {
      if (FORBIDDEN_OBJECT_KEYS.has(key) || !ALLOWED_SENSITIVE_CATEGORIES.has(key)) {
        return false;
      }
      if (typeof placeholder !== 'string' || placeholder.length > 50) {
        return false;
      }
    }

    return true;
  }

  defaultMessage(): string {
    return 'customCategoryPlaceholders must map valid SensitiveCategory keys to placeholder strings of at most 50 characters';
  }
}

export class RedactSensitiveTextDto {
  @ApiProperty({
    description: 'Raw text content to redact (max 50,000 characters)',
    example:
      'Contact user at victim@domain.com or +91 98765 43210. Location: 123 Main Street, Bangalore 560001.',
  })
  @IsString()
  @IsNotEmpty({ message: 'Input text cannot be empty' })
  @MaxLength(MAX_PRIVACY_TEXT_LENGTH, {
    message: `Input text cannot exceed ${MAX_PRIVACY_TEXT_LENGTH} characters.`,
  })
  text!: string;

  @ApiPropertyOptional({
    description:
      'Categories to redact. If omitted, all detected sensitive categories are redacted.',
    enum: SensitiveCategory,
    isArray: true,
    example: [
      SensitiveCategory.EMAIL,
      SensitiveCategory.PHONE_INDIAN,
      SensitiveCategory.PHONE_INTERNATIONAL,
      SensitiveCategory.ADDRESS,
    ],
  })
  @IsOptional()
  @IsArray()
  @ArrayUnique()
  @IsEnum(SensitiveCategory, { each: true })
  categories?: SensitiveCategory[];

  @ApiPropertyOptional({
    description:
      'Redaction masking strategy (CATEGORY_LABEL, PARTIAL_MASK, FULL_MASK, HASH, CUSTOM, REMOVE). Defaults to CATEGORY_LABEL.',
    enum: RedactionStrategy,
    default: RedactionStrategy.CATEGORY_LABEL,
  })
  @IsOptional()
  @IsEnum(RedactionStrategy)
  strategy?: RedactionStrategy;

  @ApiPropertyOptional({
    description:
      'Custom placeholder string used when strategy is set to CUSTOM (e.g. "[CONFIDENTIAL]"). Max 50 characters.',
    example: '[CONFIDENTIAL]',
  })
  @IsOptional()
  @IsString()
  @MaxLength(50)
  customPlaceholder?: string;

  @ApiPropertyOptional({
    description:
      'Per-category custom placeholder mapping (e.g. { EMAIL: "[PRIVATE_EMAIL]", ADDRESS: "[REDACTED_LOCATION]" }).',
    example: {
      EMAIL: '[PRIVATE_EMAIL]',
      ADDRESS: '[REDACTED_LOCATION]',
    },
  })
  @IsOptional()
  @IsObject()
  @Validate(IsValidCategoryPlaceholderMap)
  customCategoryPlaceholders?: Partial<Record<SensitiveCategory, string>>;

  @ApiPropertyOptional({
    description:
      'Minimum confidence threshold required to trigger redaction. Defaults to LOW.',
    enum: ConfidenceLevel,
    default: ConfidenceLevel.LOW,
  })
  @IsOptional()
  @IsEnum(ConfidenceLevel)
  minConfidence?: ConfidenceLevel;
}
