import { ApiProperty } from '@nestjs/swagger';
import { ArrayMaxSize, ArrayMinSize, IsArray, IsUUID } from 'class-validator';

export class LinkReportsDto {
  @ApiProperty({ type: [String], format: 'uuid' })
  @IsArray({ message: 'reportIds must be an array' })
  @ArrayMinSize(1, { message: 'At least one report ID must be provided' })
  @ArrayMaxSize(100, { message: 'Cannot link more than 100 reports in a single request' })
  @IsUUID('4', {
    each: true,
    message: 'Each report ID must be a valid UUID',
  })
  reportIds!: string[];
}
